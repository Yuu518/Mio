package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestStream(t *testing.T) {
	for _, service := range []string{"", "mio"} {
		t.Run("h2"+service, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			server, client := net.Pipe()
			defer client.Close()
			defer server.Close()
			opt := Options{Path: "/mio", Service: service, Idle: time.Second, Handshake: time.Second}
			ready := make(chan struct{})
			go func() {
				defer close(ready)
				opt.Serve(ctx, server, func(ctx context.Context, c net.Conn) error {
					Authenticated(ctx)
					_, err := io.Copy(c, c)
					return err
				})
			}()
			tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
			defer tr.CloseIdleConnections()
			payload := []byte("mio")
			path := "/mio"
			if service != "" {
				path += "/Tun"
				payload = append([]byte{0, 0, 0, 0, 5, 10, 3}, payload...)
			}
			req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost"+path, bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/grpc")
			res, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || !bytes.Equal(got, payload) || service != "" && res.Trailer.Get("Grpc-Status") != "0" {
				t.Fatal(got, res.Trailer, err)
			}
			client.Close()
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
