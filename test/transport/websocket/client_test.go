package websocket_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"mio/option"
	"mio/service/panel/xboard"
	"mio/test/testutil"
)

func TestLegacyWebSocketNegotiation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var url string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path == "/api/v2/server/handshake" && !q.Has("token") {
			if r.Header.Get("Authorization") != "Bearer old+token" {
				t.Error("missing initial bearer")
			}
			w.WriteHeader(422)
			fmt.Fprint(w, `{"errors":{"token":["The token field is required."]}}`)
			return
		}
		if q.Get("token") != "old+token" || q.Get("node_id") != "7" || r.Header.Get("Authorization") != "" {
			t.Error("wrong legacy websocket credentials")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/api/v2/server/handshake" {
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"%s/ws?token=stale"}}`, url)
			return
		}
		if q.Get("sync_mode") != "notify" {
			t.Error("expected notification mode")
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.CloseNow()
		if err := c.Write(ctx, websocket.MessageText, []byte(`{"event":"auth.success","data":{"node_id":7}}`)); err != nil {
			t.Error(err)
			return
		}
		<-ctx.Done()
	}))
	defer srv.Close()
	url = strings.Replace(srv.URL, "http", "ws", 1)
	c, err := xboard.New(option.Panel{URL: srv.URL, Token: "old+token", Version: 2, NodeID: 7, Mode: "node", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	events := make(chan xboard.Event, 4)
	done := make(chan struct{})
	go func() { defer close(done); c.Watch(ctx, events) }()
	defer func() { cancel(); <-done }()
	select {
	case e := <-events:
		if e.Kind != "auth.success" || e.Mode != "notify" || e.ID != 7 || !c.Current(e) {
			t.Fatal("legacy authentication failed")
		}
	case <-ctx.Done():
		t.Fatal("missing legacy handshake")
	}
}

func TestWebSocketSynchronization(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sent := make(chan bool, 1)
	var url string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing token")
		}
		if r.URL.Path == "/api/v2/server/handshake" {
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"%s/ws","sync_modes":["delta","notify"]}}`, url)
			return
		}
		if r.URL.Query().Get("sync_mode") != "delta" || r.URL.Query().Get("machine_id") != "7" || r.URL.Query().Get("nodes_mode") != "notify" || r.URL.Query().Get("token") != "" {
			t.Error("unexpected handshake")
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.CloseNow()
		for _, msg := range []string{`{"event":"auth.success","data":{"machine_id":7,"node_ids":[8]}}`, `{"event":"ping"}`, `{"event":"sync.devices","data":{"node_id":8,"users":{"9":["192.0.2.8"]}}}`, `{"event":"sync.user.delta","data":{"node_id":8,"action":"add","users":[{"id":9,"uuid":"2527b4db-aebb-40fc-979d-6fbc482566e9"}]}}`, `{"event":"sync.user.delta","data":{"node_id":8,"action":"remove","users":[{"id":9}]}}`} {
			if err := c.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
				t.Error(err)
				return
			}
		}
		got := map[string]bool{}
		for range 2 {
			_, raw, err := c.Read(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			var event xboard.Event
			if json.Unmarshal(raw, &event) != nil {
				t.Error("bad response")
				return
			}
			got[event.Kind] = true
		}
		sent <- got["pong"] && got["request.devices"]
		<-ctx.Done()
	}))
	defer srv.Close()
	defer cancel()
	url = strings.Replace(srv.URL, "http", "ws", 1)
	path := filepath.Join(testutil.Dir(t), "token")
	if err := os.WriteFile(path, []byte("test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := xboard.New(option.Panel{URL: srv.URL, TokenFile: path, Version: 2, MachineID: 7, Mode: "machine", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	events := make(chan xboard.Event, 8)
	done := make(chan struct{})
	go func() { defer close(done); c.Watch(ctx, events) }()
	defer func() { cancel(); <-done }()
	snap := &xboard.Snapshot{Member: xboard.Member{ID: 8, Type: "snell"}, Inbound: option.Inbound{Protocol: "snell"}, Legacy: true}
	for _, kind := range []string{"auth.success", "sync.devices", "sync.user.delta", "sync.user.delta"} {
		select {
		case <-ctx.Done():
			t.Fatal("missing event", kind)
		case e := <-events:
			if e.Kind != kind || e.Mode != "delta" {
				t.Fatal(e.Kind)
			}
			if kind == "sync.user.delta" {
				next, err := c.Delta(e, snap, 10)
				if err != nil {
					t.Fatal(err)
				}
				if snap.Len() == 0 && next.User(9).Auth.Key != "2527b4db-aebb-40fc-979d-6fbc482566e9" || snap.Len() == 1 && next.Len() != 0 {
					t.Fatal("unexpected legacy user delta")
				}
				snap = next
			}
			if kind == "sync.devices" {
				ips, err := e.Devices()
				if err != nil || e.ID != 8 || len(ips[9]) != 1 {
					t.Fatal("missing devices", err)
				}
				c.Send(8, "request.devices", nil)
			}
		}
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case ok := <-sent:
		if !ok {
			t.Fatal("missing replies")
		}
	}
}
