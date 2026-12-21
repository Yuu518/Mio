package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"

	"github.com/miekg/dns"
)

func (a Upstream) httpExchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	data, err := q.Pack()
	if err != nil {
		return nil, err
	}
	if a.reuse != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { a.reuse(info.Reused) }})
	}
	if end, ok := ctx.Deadline(); ok {
		ctx = context.WithValue(ctx, dialDeadline{}, end)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.uri, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := a.web.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || media != "application/dns-message" {
		return nil, errors.New("invalid DNS HTTP response")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(raw) > 65535 {
		return nil, errors.New("invalid DNS body")
	}
	msg := new(dns.Msg)
	return msg, msg.Unpack(raw)
}
