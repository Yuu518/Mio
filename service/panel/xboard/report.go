package xboard

import (
	"context"
	"errors"
	"net/http"
	"time"

	"mio/common/metrics"
	"mio/service/accounting"
)

type Policy struct {
	Pull int `json:"pull_interval"`
	Push int `json:"push_interval"`
}

func Enabled(v *bool) bool { return v == nil || *v }
func (c *Client) Intervals() (time.Duration, time.Duration) {
	p := c.Panel
	if p.AutoPull && c.policy.Pull > 0 && c.policy.Pull <= 86400 {
		p.Pull = time.Duration(c.policy.Pull) * time.Second
	}
	if p.AutoPush && c.policy.Push > 0 && c.policy.Push <= 86400 {
		p.Push = time.Duration(c.policy.Push) * time.Second
	}
	return p.Pull, p.Push
}

type Payload struct {
	Traffic map[int64][2]uint64 `json:"traffic,omitempty"`
	Stream  string              `json:"report_stream,omitempty"`
	Seq     uint64              `json:"report_seq,omitempty"`
	Alive   map[int64][]string  `json:"alive,omitempty"`
	Online  map[int64]int       `json:"online,omitempty"`
	Metrics map[string]any      `json:"metrics,omitempty"`
	Status  *metrics.Status     `json:"status,omitempty"`
	Parts   bool                `json:"report_parts,omitempty"`
}
type Part struct {
	OK     bool   `json:"ok"`
	Code   int    `json:"code"`
	Stream string `json:"report_stream"`
	Seq    uint64 `json:"report_seq"`
}
type Receipt struct {
	Traffic Part `json:"traffic"`
	Status  Part `json:"status"`
}

func (p Payload) Confirmed(r Receipt) bool {
	return len(p.Traffic) > 0 && r.Traffic.OK && p.Stream == r.Traffic.Stream && p.Seq == r.Traffic.Seq
}

func (c *Client) Submit(ctx context.Context, id int64, p Payload) (Receipt, error) {
	var response struct {
		Results Receipt `json:"results"`
	}
	p.Parts = true
	_, _, err := c.request(ctx, id, "report", p, &response, "")
	return response.Results, err
}

func (c *Client) VerifyBatch(ctx context.Context, id int64) (bool, error) {
	if !c.MachineBatch || time.Now().Before(c.batchRetry) {
		return false, nil
	}
	if c.verified {
		return true, nil
	}
	var response struct {
		Results struct {
			Nodes map[int64]Receipt `json:"nodes"`
		} `json:"results"`
	}
	payload := map[string]any{"nodes": map[int64]any{id: map[string]any{"metrics": map[string]any{}}}}
	_, _, err := c.request(ctx, 0, "machine/report", payload, &response, "")
	if errors.Is(err, HTTPError(http.StatusNotFound)) || errors.Is(err, HTTPError(http.StatusMethodNotAllowed)) {
		c.LegacyMachine = true
		c.batchRetry = time.Now().Add(30 * time.Minute)
		return false, nil
	}
	c.verified = err == nil && response.Results.Nodes[id].Status.OK
	if c.verified {
		c.LegacyMachine = false
		c.batchRetry = time.Time{}
	}
	return c.verified, err
}

func (c *Client) Batch(ctx context.Context, status *metrics.Status, nodes map[int64]Payload) (map[int64]Receipt, error) {
	var response struct {
		Results struct {
			Nodes   map[int64]Receipt `json:"nodes"`
			Machine Part              `json:"machine"`
		} `json:"results"`
	}
	body := map[string]any{"nodes": nodes}
	if status != nil {
		body["status"] = status
	}
	if _, _, err := c.request(ctx, 0, "machine/report", body, &response, ""); err != nil {
		return nil, err
	}
	if response.Results.Nodes == nil && len(nodes) > 0 {
		return nil, errors.New("missing node receipts")
	}
	if status != nil && !response.Results.Machine.OK {
		return response.Results.Nodes, errors.New("machine status not acknowledged")
	}
	return response.Results.Nodes, nil
}

func (c *Client) CanReport(s *Snapshot) bool {
	if !s.LegacyReport {
		return true
	}
	if s.reportAuth == nil || c.receipts.modern(s.Member.ID) {
		return false
	}
	token, err := c.token()
	auth := c.authentication(token)
	return err == nil && auth != nil && auth.identity == s.reportAuth.identity
}

func (c *Client) legacySubmit(ctx context.Context, id int64, p Payload) error {
	if c.receipts.modern(id) {
		return errors.New("refusing XBoard receipt downgrade")
	}
	var result struct {
		Data bool `json:"data"`
	}
	if _, _, err := c.request(ctx, id, "report", p, &result, ""); err != nil {
		return err
	}
	if !result.Data {
		return errors.New("unconfirmed legacy XBoard report")
	}
	return nil
}

func (c *Client) MachineStatus(ctx context.Context, status *metrics.Status) error {
	var result struct {
		Data bool `json:"data"`
	}
	if _, _, err := c.request(ctx, 0, "machine/status", status, &result, ""); err != nil {
		return err
	}
	if !result.Data {
		return errors.New("unconfirmed XBoard machine status")
	}
	return nil
}

func (c *Client) LegacyTraffic(ctx context.Context, id int64, b accounting.Batch) error {
	if c.Panel.Version == 2 {
		return c.legacySubmit(ctx, id, Payload{Traffic: b.Traffic})
	}
	var result struct {
		Data bool `json:"data"`
		Ret  int  `json:"ret"`
	}
	var payload any = b.Traffic
	path := "push"
	if c.Panel.Variant == "tidalab" {
		path = "submit"
		rows := make([]map[string]uint64, 0, len(b.Traffic))
		for uid, amount := range b.Traffic {
			rows = append(rows, map[string]uint64{"user_id": uint64(uid), "u": amount[0], "d": amount[1]})
		}
		payload = rows
	}
	if _, _, err := c.request(ctx, id, path, payload, &result, ""); err != nil {
		return err
	}
	if result.Data || result.Ret == 1 {
		return nil
	}
	return errors.New("missing legacy traffic acknowledgement")
}

func (c *Client) LegacyStatus(ctx context.Context, id int64, p Payload) error {
	if c.Panel.Version == 2 {
		return c.legacySubmit(ctx, id, Payload{Alive: p.Alive, Online: p.Online, Status: p.Status, Metrics: p.Metrics})
	}
	if c.Panel.Variant == "tidalab" {
		return nil
	}
	var ack struct {
		Data bool `json:"data"`
	}
	if len(p.Alive) > 0 {
		if _, _, err := c.request(ctx, id, "alive", p.Alive, &ack, ""); err != nil {
			return err
		}
		if !ack.Data {
			return errors.New("unconfirmed device update")
		}
	}
	if p.Status != nil {
		ack.Data = false
		if _, _, err := c.request(ctx, id, "status", p.Status, &ack, ""); err != nil {
			return err
		}
		if !ack.Data {
			return errors.New("unconfirmed status update")
		}
	}
	return nil
}
