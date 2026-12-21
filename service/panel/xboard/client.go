package xboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mio/option"
	"mio/service/accounting"
)

type HTTPError int

func (e HTTPError) Error() string { return "XBoard HTTP " + strconv.Itoa(int(e)) }

var ErrUnavailable = errors.New("XBoard machine unavailable")
var ErrDisabled = errors.New("XBoard node disabled")

type Client struct {
	auth                atomic.Pointer[tokenAuth]
	pins                protocolPins
	receipts            protocolPins
	successes, failures atomic.Uint64
	vault               *Archive
	issuing             atomic.Bool
	issuance            sync.WaitGroup
	retryAfter          map[string]time.Time
	channel             atomic.Pointer[channel]
	policy              Policy
	machineTag          string
	members             []Member
	MachineBatch        bool
	LegacyMachine       bool
	batchRetry          time.Time
	verified            bool

	Panel  option.Panel
	http   *http.Client
	base   string
	prefix string
}

type Member struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

func New(p option.Panel) (*Client, error) {
	if err := p.ValidateToken(); err != nil {
		return nil, err
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid panel URL")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, errors.New("XBoard needs HTTPS outside loopback")
	}
	base := strings.TrimRight(u.String(), "/") + "/api/v2/server/"
	if p.Version == 1 {
		variant := "UniProxy"
		if p.Variant == "tidalab" {
			if p.Protocol == "trojan" {
				variant = "TrojanTidalab"
			} else {
				variant = "ShadowsocksTidalab"
			}
		}
		base = strings.TrimRight(u.String(), "/") + "/api/v1/server/" + variant + "/"
	}
	prefix := fmt.Sprintf("xboard:%s:%x:%d:", p.Name, sha256.Sum256([]byte(base)), p.MachineID)
	h := &http.Client{Timeout: p.Timeout, Transport: &http.Transport{ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second, MaxIdleConns: 4}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := &Client{Panel: p, http: h, base: base, prefix: prefix}
	if _, err = c.token(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) Close()               { c.issuance.Wait(); c.http.CloseIdleConnections() }
func (c *Client) Name(id int64) string { return c.prefix + strconv.FormatInt(id, 10) }
func (c *Client) token() (string, error) {
	if c.Panel.Token != "" {
		return c.Panel.Token, nil
	}
	b, e := option.ReadFile(c.Panel.TokenFile, 4096)
	if e != nil {
		return "", e
	}
	s := strings.TrimSpace(string(b))
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "", errors.New("invalid panel token file")
	}
	return s, nil
}

func (c *Client) Metrics() (uint64, uint64, bool) {
	return c.successes.Load(), c.failures.Load(), c.channel.Load() != nil
}

func (c *Client) request(ctx context.Context, id int64, path string, body, out any, tag string) (string, bool, error) {
	result, changed, err := c.do(ctx, id, path, body, out, tag)
	if err != nil {
		c.failures.Add(1)
	} else {
		c.successes.Add(1)
	}
	return result, changed, err
}

func (c *Client) do(ctx context.Context, id int64, path string, body, out any, tag string) (string, bool, error) {
	token, err := c.token()
	if err != nil {
		return "", false, err
	}
	discovery := c.Panel.Version == 2 && (path == "config" || path == "machine/nodes" || path == "handshake")
	auth := c.authentication(token)
	useQuery := auth != nil && auth.query
	probe := discovery && (auth == nil || useQuery && time.Since(auth.checked) > 30*time.Minute)
	if probe {
		useQuery = false
	}
	result, changed, err := c.exchange(ctx, id, path, body, out, tag, token, useQuery)
	if err == errTokenRequired {
		if !probe {
			return "", false, HTTPError(http.StatusUnprocessableEntity)
		}
		useQuery = true
		result, changed, err = c.exchange(ctx, id, path, body, out, tag, token, true)

	}
	if probe && err == nil {
		c.auth.Store(&tokenAuth{identity: sha256.Sum256([]byte(token)), query: useQuery, checked: time.Now()})
	}
	return result, changed, err
}

func (c *Client) exchange(ctx context.Context, id int64, path string, body, out any, tag, token string, useQuery bool) (string, bool, error) {
	query := url.Values{}
	if c.Panel.MachineID != 0 {
		query.Set("machine_id", strconv.FormatInt(c.Panel.MachineID, 10))
	}
	if id != 0 {
		query.Set("node_id", strconv.FormatInt(id, 10))
	}
	if c.Panel.Version == 1 || useQuery {
		query.Set("token", token)
	}
	if c.Panel.Version == 1 {
		kind := c.Panel.Protocol
		if kind == "hysteria2" {
			kind = "hysteria"
		}
		query.Set("node_type", kind)
		if path == "config" && c.Panel.Variant == "tidalab" {
			var port uint16
			if len(c.Panel.Ports) > 0 {
				port = c.Panel.Ports[0]
			}
			query.Set("local_port", strconv.Itoa(int(port)))
		}
	}
	if path == "config" || path == "machine/nodes" {
		query.Set("config_format", "2")
	}
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return "", false, err
		}
		method = http.MethodPost
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path+"?"+query.Encode(), reader)
	if err != nil {
		return "", false, err
	}
	if c.Panel.Version != 1 && !useQuery {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tag != "" {
		req.Header.Set("If-None-Match", tag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		return "", false, errors.New("panel request failed")
	}
	defer resp.Body.Close()
	if current, e := c.token(); e != nil || current != token {
		return "", false, errors.New("panel token changed during request")
	}
	if resp.StatusCode == 304 && tag != "" {
		return tag, false, nil
	}
	if resp.StatusCode == 403 && resp.Header.Get("X-Xboard-Machine-State") == "unavailable" {
		return "", false, ErrUnavailable
	}
	if id > 0 && resp.StatusCode == http.StatusGone && resp.Header.Get("X-Xboard-Node-State") == "unavailable" {
		return "", false, ErrDisabled
	}
	const maxBody = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return "", false, errors.New("invalid panel response size")
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == http.StatusUnprocessableEntity && !useQuery && c.Panel.Version == 2 && missingToken(raw) {
			return "", false, errTokenRequired
		}
		var failure struct{ Message string }
		if resp.StatusCode == 403 && json.Unmarshal(raw, &failure) == nil && failure.Message == "Server is disabled" {
			return "", false, ErrDisabled
		}
		return "", false, HTTPError(resp.StatusCode)
	}
	if current, e := c.token(); e != nil || current != token {
		return "", false, errors.New("panel token changed during request")
	}
	if json.Unmarshal(raw, out) != nil {
		return "", false, fmt.Errorf("invalid XBoard %s payload", path)
	}
	return resp.Header.Get("ETag"), true, nil
}

func (c *Client) Members(ctx context.Context) ([]Member, error) {
	if c.Panel.Mode == "node" {
		return []Member{{ID: c.Panel.NodeID, Type: c.Panel.Protocol}}, nil
	}
	var body struct {
		Nodes []Member `json:"nodes"`
		Sync  *Policy  `json:"sync"`
		Base  *Policy  `json:"base_config"`
	}
	tag, changed, err := c.request(ctx, 0, "machine/nodes", struct{}{}, &body, c.machineTag)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			c.verified = false
			c.machineTag = ""
			c.members = nil
		}
		return nil, err
	}
	if !changed {
		return c.members, nil
	}
	if body.Nodes == nil {
		return nil, errors.New("machine membership list missing")
	}
	seen := map[int64]bool{}
	for _, m := range body.Nodes {
		if m.ID <= 0 || m.Type == "" || seen[m.ID] {
			return nil, errors.New("malformed machine membership")
		}
		seen[m.ID] = true
	}
	c.MachineBatch = body.Sync != nil
	c.LegacyMachine = !c.MachineBatch && body.Base != nil || c.MachineBatch && !c.batchRetry.IsZero()
	if body.Sync != nil {
		c.policy = *body.Sync
	} else if body.Base != nil {
		c.policy = *body.Base
	}
	if !c.MachineBatch {
		c.batchRetry = time.Time{}
		c.verified = false
	}
	c.members = body.Nodes
	c.machineTag = tag
	return body.Nodes, nil
}

func (c *Client) Report(ctx context.Context, id int64, b accounting.Batch) error {
	data := map[string]any{"report_parts": true, "report_stream": b.Stream, "report_seq": b.Seq, "traffic": b.Traffic}
	var ack struct {
		Results struct {
			Traffic struct {
				OK     bool   `json:"ok"`
				Stream string `json:"report_stream"`
				Seq    uint64 `json:"report_seq"`
				Code   int    `json:"code"`
			} `json:"traffic"`
		} `json:"results"`
	}
	if _, _, err := c.request(ctx, id, "report", data, &ack, ""); err != nil {
		return err
	}
	part := ack.Results.Traffic
	if !part.OK || part.Stream != b.Stream || part.Seq != b.Seq {
		return fmt.Errorf("unconfirmed traffic batch %d (code %d)", b.Seq, part.Code)
	}
	return nil
}

func (c *Client) Presence(ctx context.Context, id int64, alive map[int64][]string, online map[int64]int) error {
	var ack struct {
		Results struct{ Status struct{ OK bool } }
	}
	payload := map[string]any{"report_parts": true, "online": online, "alive": alive}
	if _, _, err := c.request(ctx, id, "report", payload, &ack, ""); err != nil {
		return err
	}
	if !ack.Results.Status.OK {
		return errors.New("XBoard presence update unconfirmed")
	}
	return nil
}
