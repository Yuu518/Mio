package websocket

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestUpgrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer raw.Close()
		c, err := Upgrade(ctx, raw, "/stream", ln.Addr().String(), true)
		if err == nil {
			defer c.Close()
			_, err = io.CopyN(c, c, 3)
		}
		done <- err
	}()
	client, _, err := websocket.Dial(ctx, "ws://"+ln.Addr().String()+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	if err = client.Write(ctx, websocket.MessageBinary, []byte("mio")); err != nil {
		t.Fatal(err)
	}
	kind, data, err := client.Read(ctx)
	if err != nil || kind != websocket.MessageBinary || string(data) != "mio" {
		t.Fatal(data, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
