package xboard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"mio/transport/websocket"
)

var errNoWebSocket = errors.New("WebSocket not supported")
var errSyncMode = errors.New("unsupported WebSocket sync mode")

type Event struct {
	Mode     string `json:"-"`
	identity [32]byte
	Kind     string          `json:"event"`
	Data     json.RawMessage `json:"data"`
	ID       int64           `json:"-"`
}
type channel struct {
	*websocket.Conn
	ctx context.Context
}

func (c *Client) Current(e Event) bool {
	if e.Kind == "disconnected" {
		return true
	}
	token, err := c.token()
	return err == nil && sha256.Sum256([]byte(token)) == e.identity
}

func (c *Client) Watch(ctx context.Context, events chan<- Event) {
	retry := c.Panel.Retry
	delay := retry.Initial
	if delay <= 0 {
		delay = time.Second
	}
	for ctx.Err() == nil {
		started := time.Now()
		err := c.listen(ctx, events)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			delay = max(time.Second, retry.Initial)
		}
		wait := delay
		if errors.Is(err, errNoWebSocket) {
			wait = 10 * time.Minute
			delay = max(time.Second, retry.Initial)
		} else {
			delay = min(2*delay, max(retry.Max, time.Second))
		}
		wait = time.Duration(float64(wait) * (1 + retry.Jitter*(rand.Float64()*2-1)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(500*time.Millisecond, wait)):
		}
	}
}

func (c *Client) listen(ctx context.Context, events chan<- Event) error {
	var handshake struct {
		WS struct {
			Enabled bool     `json:"enabled"`
			Reason  string   `json:"reason"`
			URL     string   `json:"ws_url"`
			Modes   []string `json:"sync_modes"`
		} `json:"websocket"`
	}
	if _, _, err := c.request(ctx, c.Panel.NodeID, "handshake", nil, &handshake, ""); err != nil {
		switch err {
		case HTTPError(http.StatusNotFound), HTTPError(http.StatusMethodNotAllowed), HTTPError(http.StatusNotImplemented):
			return errNoWebSocket
		}
		return err
	}
	if !handshake.WS.Enabled {
		if handshake.WS.Reason == "unavailable" {
			return errors.New("WebSocket temporarily unavailable")
		}
		return errNoWebSocket
	}
	endpoint, err := url.Parse(handshake.WS.URL)
	base, _ := url.Parse(c.Panel.URL)
	if err != nil || endpoint.User != nil || endpoint.Host == "" || !strings.EqualFold(endpoint.Host, base.Host) && (endpoint.Scheme != "wss" || !strings.EqualFold(endpoint.Host, c.Panel.WSHost)) || endpoint.Scheme != "wss" && !(base.Scheme == "http" && endpoint.Scheme == "ws") {
		return errors.New("unapproved WebSocket endpoint")
	}
	modes := handshake.WS.Modes
	if len(modes) == 0 {
		modes = []string{"notify"}
	}
	for _, mode := range []string{"delta", "notify"} {
		if !slices.Contains(modes, mode) {
			continue
		}
		if err := c.subscribe(ctx, events, *endpoint, mode); !errors.Is(err, errSyncMode) {
			return err
		}
	}
	return errNoWebSocket
}

func modeRejected(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusNotAcceptable, http.StatusUnprocessableEntity:
		var failure struct {
			Errors map[string]json.RawMessage `json:"errors"`
			Code   string                     `json:"code"`
		}
		if json.NewDecoder(resp.Body).Decode(&failure) != nil {
			return false
		}
		if len(failure.Errors) != 0 {
			return len(failure.Errors) == 1 && failure.Errors["sync_mode"] != nil
		}
		return failure.Code == "unsupported_sync_mode"
	}
	return false
}

func (c *Client) subscribe(parent context.Context, events chan<- Event, endpoint url.URL, mode string) error {
	query := endpoint.Query()
	query.Del("token")
	if c.Panel.MachineID > 0 {
		query.Set("machine_id", strconv.FormatInt(c.Panel.MachineID, 10))
		query.Set("nodes_mode", "notify")
	} else {
		query.Set("node_id", strconv.FormatInt(c.Panel.NodeID, 10))
	}
	query.Set("sync_mode", mode)
	token, err := c.token()
	if err != nil {
		return err
	}
	headerToken := token
	if auth := c.authentication(token); auth != nil && auth.query {
		query.Set("token", token)
		headerToken = ""
	}
	endpoint.RawQuery = query.Encode()
	client := *c.http
	client.Timeout = 0
	dial, cancel := context.WithTimeout(parent, c.Panel.Timeout)
	conn, resp, err := websocket.DialResponse(dial, endpoint.String(), headerToken, &client)
	cancel()
	if err != nil {
		if modeRejected(resp) {
			return errSyncMode
		}
		return err
	}
	defer conn.Close()
	ctx, stop := context.WithCancel(parent)
	defer stop()
	go func() {
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if current, err := c.token(); err != nil || current != token {
					stop()
					return
				}
			}
		}
	}()
	ch := &channel{conn, ctx}
	defer func() {
		if c.channel.CompareAndSwap(ch, nil) {
			select {
			case events <- Event{Kind: "disconnected"}:
			case <-parent.Done():
			}
		}
	}()
	auth, cancelAuth := context.WithTimeout(ctx, c.Panel.Timeout)
	defer cancelAuth()
	authed := false
	for {
		read := ctx
		if !authed {
			read = auth
		}
		data, err := conn.Read(read)
		if err != nil {
			return err
		}
		var event Event
		if err = json.Unmarshal(data, &event); err != nil {
			return err
		}
		if event.Kind == "ping" {
			if err = conn.Write(ctx, []byte(`{"event":"pong"}`)); err != nil {
				return err
			}
			continue
		}
		if event.Kind == "error" {
			var failure struct {
				Code string `json:"code"`
			}
			if !authed && json.Unmarshal(event.Data, &failure) == nil && failure.Code == "unsupported_sync_mode" {
				return errSyncMode
			}
			return errors.New("panel synchronization interrupted")
		}
		var info struct {
			Node    int64  `json:"node_id"`
			Machine int64  `json:"machine_id"`
			Mode    string `json:"sync_mode"`
		}
		err = json.Unmarshal(event.Data, &info)
		if event.Kind == "auth.success" {
			if err != nil || authed || c.Panel.MachineID != 0 && info.Machine != c.Panel.MachineID || c.Panel.NodeID != 0 && info.Node != c.Panel.NodeID {
				return errors.New("mismatched WebSocket identity")
			}
			if info.Mode == "notify" {
				mode = "notify"
			}
			cancelAuth()
			c.channel.Store(ch)
			authed = true
		} else if !authed {
			continue
		}
		event.Mode = mode
		event.identity = sha256.Sum256([]byte(token))
		event.ID = info.Node
		if event.ID == 0 {
			event.ID = c.Panel.NodeID
		}
		switch event.Kind {
		case "auth.success", "sync.nodes", "sync.config", "sync.users", "sync.devices", "sync.user.delta":
			select {
			case events <- event:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func (c *Client) Send(id int64, kind string, fields map[string]any) {
	ch := c.channel.Load()
	if ch == nil {
		return
	}
	data := map[string]any{"node_id": id}
	for k, v := range fields {
		data[k] = v
	}
	payload, err := json.Marshal(map[string]any{"event": kind, "data": data})
	if err == nil && len(payload) <= 1<<20 {
		ch.Write(ch.ctx, payload)
	}
}

func (e Event) Devices() (map[int64][]netip.Addr, error) {
	var data struct {
		Users json.RawMessage `json:"users"`
	}
	if json.Unmarshal(e.Data, &data) != nil || len(data.Users) == 0 || string(data.Users) == "null" {
		return nil, errors.New("missing device snapshot")
	}
	out := make(map[int64][]netip.Addr)
	if string(data.Users) == "[]" {
		return out, nil
	}
	if err := json.Unmarshal(data.Users, &out); err != nil {
		return nil, err
	}
	for id, ips := range out {
		if id <= 0 {
			return nil, errors.New("invalid device owner")
		}
		for i, ip := range ips {
			if !ip.IsValid() {
				return nil, errors.New("invalid device address")
			}
			ips[i] = ip.Unmap()
		}
	}
	return out, nil
}
