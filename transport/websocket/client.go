package websocket

import (
	"context"
	"net/http"
	"time"

	"github.com/coder/websocket"
)

type Conn struct{ c *websocket.Conn }

func Dial(ctx context.Context, url, token string, client *http.Client) (*Conn, error) {
	c, _, err := DialResponse(ctx, url, token, client)
	return c, err
}

func DialResponse(ctx context.Context, url, token string, client *http.Client) (*Conn, *http.Response, error) {
	options := &websocket.DialOptions{HTTPClient: client}
	if token != "" {
		options.HTTPHeader = http.Header{"Authorization": []string{"Bearer " + token}}
	}
	c, resp, err := websocket.Dial(ctx, url, options)
	if err != nil {
		return nil, resp, err
	}
	c.SetReadLimit(32 << 20)
	return &Conn{c}, resp, nil
}
func (c *Conn) Read(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	_, data, err := c.c.Read(ctx)
	return data, err
}
func (c *Conn) Write(ctx context.Context, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.c.Write(ctx, websocket.MessageText, data)
}
func (c *Conn) Close() { c.c.CloseNow() }
