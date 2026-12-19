package app

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"mio/config"
	"mio/panel/xboard"
)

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
	client, err := xboard.New(config.Panel{
		Name: "main", Version: 2, URL: panel.URL, Token: "local-test", Timeout: time.Second,
		Report: config.PanelReport{Traffic: &off, Status: &off},
	})
	check(t, err)
	defer client.Close()
	s := &Server{ctx: t.Context(), started: time.Now()}
	s.current.Store(&plan{})
	snapshots := map[int64]*xboard.Snapshot{42: {}}
	previous := map[int64]map[int64]bool{}
	for range want {
		s.reportPanel(client, snapshots, previous, nil)
	}
	if int(calls.Load()) != len(want) {
		t.Fatal("missing node metrics")
	}
}
