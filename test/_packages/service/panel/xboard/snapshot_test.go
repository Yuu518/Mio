package xboard

import (
	"bytes"
	"fmt"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"mio/common/kv"
	"mio/test/testutil"
)

func TestUnchangedUserCache(t *testing.T) {
	for _, ttl := range []time.Duration{0, time.Hour} {
		t.Run(ttl.String(), func(t *testing.T) {
			var count atomic.Int32
			p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/config":
					fmt.Fprint(w, `{"node_config":{"listen_ip":"127.0.0.1","server_port":4000,"protocol":"snell","version":6,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`)
				case "/api/v2/server/user":
					a := `{"id":1,"revision":1,"credential":{"psk":"2527b4db-aebb-40fc-979d-6fbc482566e9"}}`
					b := fmt.Sprintf(`{"id":2,"revision":1,"credential":{"psk":"%s"}}`, uid)
					switch count.Add(1) {
					case 2:
						a, b = b, a
					case 3:
						b = fmt.Sprintf(`{"id":2,"revision":1,"credential":{"psk":"%s"},"speed_limit":12}`, uid)
					}
					fmt.Fprintf(w, `{"credential_protocol":"snell","users":[%s,%s]}`, a, b)
				default:
					w.WriteHeader(404)
				}
			})
			p.MaxStale = ttl
			c, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			archive, err := c.Archive(db)
			if err != nil {
				t.Fatal(err)
			}
			var previous *Snapshot
			save := func(i int) ([]byte, []byte) {
				snap, err := c.Fetch(t.Context(), Member{7, "snell"}, previous, 100)
				if err != nil {
					t.Fatal(err)
				}
				if snap.Same(previous) != (i == 2) {
					t.Fatal("unexpected change", i)
				}
				previous = snap
				if err = archive.Save(map[int64]Saved{7: {Snapshot: snap, Updated: time.Now().Add(time.Duration(i-5) * time.Minute)}}); err != nil {
					t.Fatal(err)
				}
				var list, meta []byte
				if err = db.View(func(tx *kv.Tx) error {
					b := tx.Bucket(archiveBucket)
					list = bytes.Clone(b.Get(archive.userKey(7, 2)))
					meta = bytes.Clone(b.Get(archive.key[:]))
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if len(list) == 0 || len(meta) == 0 || bytes.Contains(list, []byte(uid)) {
					t.Fatal("invalid encrypted record")
				}
				return list, meta
			}
			list, meta := save(1)
			first := userBytes(t, archive, 1)
			archive, err = c.Archive(db)
			if err != nil {
				t.Fatal(err)
			}
			items, err := archive.Load(ttl)
			if err != nil {
				t.Fatal(err)
			}
			previous = items[7].Snapshot
			list2, meta2 := save(2)
			if !bytes.Equal(list, list2) || bytes.Equal(meta, meta2) != (ttl == 0) {
				t.Fatal("unnecessary database rewrite or missing timestamp")
			}
			list3, _ := save(3)
			if !bytes.Equal(first, userBytes(t, archive, 1)) {
				t.Fatal("full response rewrote an unchanged user")
			}
			if bytes.Equal(list2, list3) {
				t.Fatal("changed user limit was not saved")
			}
			if err = archive.Save(nil); err != nil {
				t.Fatal(err)
			}
			if err = db.View(func(tx *kv.Tx) error {
				if b := tx.Bucket(archiveBucket); b.Get(archive.userKey(7, 2)) != nil || b.Get(archive.key[:]) != nil {
					t.Fatal("orphaned cache")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
