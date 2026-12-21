package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mio/option"
	"mio/service/accounting"
	"mio/service/panel/xboard"
	"mio/test/testutil"
)

func TestLegacyV2TrafficRecovery(t *testing.T) {
	for _, response := range []string{`{"data":true}`, `{"data":false}`, `{}`, `{"ret":1}`, `{"message":"The token field is required."}`, `broken`} {
		t.Run(response, func(t *testing.T) {
			var sent atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("token") != "legacy" {
					w.WriteHeader(422)
					fmt.Fprint(w, `{"errors":{"token":["validation.required"]}}`)
					return
				}
				switch filepath.Base(r.URL.Path) {
				case "config":
					fmt.Fprint(w, `{"protocol":"snell","listen_ip":"127.0.0.1","server_port":4000,"version":6,"multi_user_authentication":"psk","base_config":{"pull_interval":1,"push_interval":1}}`)
				case "user":
					fmt.Fprint(w, `{"users":[]}`)
				case "report":
					var b xboard.Payload
					if json.NewDecoder(r.Body).Decode(&b) != nil || b.Traffic[4] != [2]uint64{12, 5} || b.Parts || b.Stream != "" || b.Seq != 0 {
						t.Error("incorrect legacy batch")
					}
					sent.Add(1)
					if strings.Contains(response, "message") {
						w.WriteHeader(422)
					}
					if response == "broken" {
						panic(http.ErrAbortHandler)
					}
					fmt.Fprint(w, response)
				default:
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			c, err := xboard.New(option.Panel{Name: "legacy", Version: 2, Mode: "node", NodeID: 7, Protocol: "snell", URL: srv.URL, Token: "legacy", Timeout: time.Second})
			check(t, err)
			defer c.Close()
			snap, err := c.Fetch(t.Context(), xboard.Member{ID: 7, Type: "snell"}, nil, 10)
			check(t, err)
			if !snap.LegacyReport || !c.CanReport(snap) {
				t.Fatal("not ready")
			}
			path := filepath.Join(testutil.Dir(t), "state.db")
			name := c.Name(7)
			for i := range 2 {
				db, err := accounting.Open(path, time.Hour, nil)
				check(t, err)
				s := &Server{ctx: t.Context(), store: db}
				if i == 0 {
					counter, done, e := db.Acquire(name, 4)
					check(t, e)
					counter.Upload.Add(12)
					counter.Download.Add(5)
					done()
					check(t, db.Checkpoint())
				}
				err = s.panelService().PushTraffic(c, 7, snap.LegacyReport)
				check(t, db.Close())
				if (err == nil) != (response == `{"data":true}`) || sent.Load() != 1 {
					t.Fatal("unexpected confirmation or replay", i, err, sent.Load())
				}
			}
		})
	}
}

func TestXBoardAPIStatus(t *testing.T) {
	want := []map[string]uint64{
		{"success": 0, "failure": 0},
		{"success": 1, "failure": 0},
		{"success": 1, "failure": 1},
	}
	var calls atomic.Int32
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report struct {
			Metrics struct {
				API map[string]uint64 `json:"api"`
			} `json:"metrics"`
		}
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		call := int(calls.Add(1))
		if call > len(want) || !maps.Equal(report.Metrics.API, want[call-1]) {
			t.Errorf("report %d: unexpected API status %v", call, report.Metrics.API)
		}
		if call == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `{"results":{"status":{"ok":true}}}`)
	}))
	defer panel.Close()
	off := false
	client, err := xboard.New(option.Panel{
		Name: "main", Version: 2, URL: panel.URL, Token: "local-test", Timeout: time.Second,
		Report: option.PanelReport{Traffic: &off, Status: &off},
	})
	check(t, err)
	defer client.Close()
	s := &Server{ctx: t.Context(), started: time.Now()}
	s.current.Store(&plan{})
	snapshots := map[int64]*xboard.Snapshot{42: {}}
	previous := map[int64]map[int64]bool{}
	for range want {
		s.panelService().Report(client, snapshots, previous, nil)
	}
	if int(calls.Load()) != len(want) {
		t.Fatal("missing node metrics")
	}
}
