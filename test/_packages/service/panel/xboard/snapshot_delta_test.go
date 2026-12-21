package xboard

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mio/adapter"
	"mio/common/kv"
	"mio/option"
	"mio/test/testutil"
)

func setupArchive(t *testing.T) (*Client, *Archive) {
	t.Helper()
	client, err := New(fixturePanel(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	a, err := client.Archive(db)
	if err != nil {
		t.Fatal(err)
	}
	return client, a
}

func userBytes(t *testing.T, a *Archive, id int64) []byte {
	t.Helper()
	var b []byte
	err := a.db.View(func(tx *kv.Tx) error {
		b = bytes.Clone(tx.Bucket(archiveBucket).Get(a.userKey(7, id)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSnapshotDeltaRows(t *testing.T) {
	c, a := setupArchive(t)
	current := &Snapshot{Member: Member{7, "snell"}, Inbound: option.Inbound{Protocol: "snell"}}
	if err := c.reconcile(current, nil, []account{{ID: 1, Credential: credential{PSK: uid}, Revision: 1}, {ID: 2, Credential: credential{PSK: "bbbbbbbb-aaaa-4aaa-bbbb-aaaaaaaaaaaa"}, Revision: 1}}, 10); err != nil {
		t.Fatal(err)
	}
	save := func(s *Snapshot) {
		if err := a.Save(map[int64]Saved{7: {Snapshot: s, Updated: time.Now()}}); err != nil {
			t.Fatal(err)
		}
	}
	save(current)
	one, two := userBytes(t, a, 1), userBytes(t, a, 2)
	for i, raw := range []string{
		`{"credential_protocol":"snell","action":"add","users":[{"id":2,"revision":1,"credential":{"psk":"bbbbbbbb-aaaa-4aaa-bbbb-aaaaaaaaaaaa"},"speed_limit":4,"device_limit":3}]}`,
		`{"credential_protocol":"snell","action":"add","users":[{"id":2,"revision":2,"credential":{"psk":"cccccccc-aaaa-4aaa-bbbb-aaaaaaaaaaaa"}}]}`,
		`{"credential_protocol":"snell","action":"remove","users":[{"id":2,"revision":2}]}`,
		`{"credential_protocol":"snell","action":"add","users":[{"id":3,"revision":1,"credential":{"psk":"aaaaaaaa-bbbb-4aaa-bbbb-aaaaaaaaaaaa"}}]}`,
	} {
		next, err := c.Delta(Event{ID: 7, Data: []byte(raw)}, current, 10)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && (current.Credentials.Indexed != next.Credentials.Indexed || next.Limited() != 1 || next.User(2).Limit != 3) {
			t.Fatal("limit update replaced credentials")
		}
		var changed []int64
		next.Changes(current, func(id int64, _, _ User) error { changed = append(changed, id); return nil })
		if len(changed) != 1 || changed[0] == 1 {
			t.Fatal(changed)
		}
		save(next)
		if !bytes.Equal(one, userBytes(t, a, 1)) || len(one) == 0 {
			t.Fatal("unchanged user rewritten", i)
		}
		row := userBytes(t, a, 2)
		if i < 2 && bytes.Equal(row, two) || i >= 2 && len(row) > 0 {
			t.Fatal("unexpected user row", i)
		}
		two = row
		loaded, err := a.Load(0)
		if err != nil {
			t.Fatal(err)
		}
		current = loaded[7].Snapshot
		if current.User(1) != next.User(1) || current.User(2) != next.User(2) || current.User(3) != next.User(3) || current.Len() != next.Len() || !current.Pending() {
			t.Fatal("invalid restart", i)
		}
	}
	if err := a.db.Update(func(tx *kv.Tx) error { return tx.Bucket(archiveBucket).Delete(a.userKey(7, 1)) }); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Load(0); err == nil {
		t.Fatal("accepted missing row")
	}
}

func TestDiscardUUIDSnapshot(t *testing.T) {
	_, a := setupArchive(t)
	for _, raw := range []string{`{"Nodes":{}}`, `{"Version":2,"Nodes":{}}`, `{"Version":3,"Nodes":{}}`, `{"Version":4,"Nodes":{}}`} {
		err := a.db.Update(func(tx *kv.Tx) error {
			b, err := tx.Ensure(archiveBucket)
			if err != nil {
				return err
			}
			if err = b.Put(a.userKey(7, 1), []byte("obsolete")); err != nil {
				return err
			}
			return b.Put(a.key[:], a.aead.Seal(nil, nil, []byte(raw), a.aad[:]))
		})
		if err != nil {
			t.Fatal(err)
		}
		items, err := a.Load(0)
		if err != nil || len(items) != 0 || len(userBytes(t, a, 1)) != 0 {
			t.Fatal("restored old credential", err)
		}
	}
}

func benchmarkUsers(size int) *Snapshot {
	snap := &Snapshot{Member: Member{7, "snell"}, Inbound: option.Inbound{Protocol: "snell"}}
	e := snap.edit()
	for id := int64(1); id <= int64(size); id++ {
		key := fmt.Sprintf("aaaaaaaa-bbbb-4aaa-bbbb-%012d", id)
		e.set(id, User{Account: account{ID: id, Credential: credential{PSK: key}, Revision: 1}, Auth: adapter.Credential{Key: key}})
	}
	e.finish(snap)
	return snap
}

func BenchmarkUserDelta(b *testing.B) {
	for _, size := range []int{1000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c := new(Client)
			snap := benchmarkUsers(size)
			ev := Event{ID: 7, Data: []byte("{\"credential_protocol\":\"snell\",\"action\":\"add\",\"users\":[{\"id\":2,\"revision\":1,\"credential\":{\"psk\":\"aaaaaaaa-bbbb-4aaa-bbbb-000000000002\"},\"speed_limit\":10}]}")}
			b.ReportAllocs()
			for b.Loop() {
				next, err := c.Delta(ev, snap, size)
				if err != nil || next.Limited() != 1 {
					b.Fatal(err)
				}
			}
		})
	}
}
func BenchmarkSaveOneUser(b *testing.B) {
	for _, size := range []int{1000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			dir := testutil.Dir(b)
			token := filepath.Join(dir, "token")
			if err := os.WriteFile(token, []byte("local-test"), 0600); err != nil {
				b.Fatal(err)
			}
			c := &Client{Panel: option.Panel{TokenFile: token}, prefix: "bench"}
			db, err := kv.Open(filepath.Join(dir, "state.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			a, err := c.Archive(db)
			if err != nil {
				b.Fatal(err)
			}
			snap := benchmarkUsers(size)
			save := func(s *Snapshot) {
				if err := a.Save(map[int64]Saved{7: {Snapshot: s, Updated: time.Now()}}); err != nil {
					b.Fatal(err)
				}
			}
			save(snap)
			updated := *snap
			edit := snap.edit()
			u := snap.User(2)
			u.Account.Speed = 10
			edit.set(2, u)
			edit.finish(&updated)
			first, second := &updated, snap
			b.ReportAllocs()
			for b.Loop() {
				save(first)
				first, second = second, first
			}
		})
	}
}

func TestSnapshotSyncMigration(t *testing.T) {
	for _, mode := range []string{"", "poll", "notify", "auto", "delta"} {
		for _, jitter := range []float64{0, 0.2} {
			t.Run(fmt.Sprintf("%s/%g", mode, jitter), func(t *testing.T) { testSnapshotSyncMigration(t, mode, jitter) })
		}
	}
}

func testSnapshotSyncMigration(t *testing.T, mode string, jitter float64) {
	c, initial := setupArchive(t)
	c.Panel.LegacySync = mode
	c.Panel.Retry = option.PanelRetry{Initial: 2 * time.Second, Max: 2 * time.Minute, Jitter: jitter}
	open := func() *Archive {
		t.Helper()
		a, err := c.Archive(initial.db)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	old := open()
	snap := &Snapshot{Member: Member{7, "trojan"}, Inbound: option.Inbound{Protocol: "trojan"}}
	if err := c.reconcile(snap, nil, []account{{ID: 1, Credential: credential{Password: uid}, Revision: 1}}, 10); err != nil {
		t.Fatal(err)
	}
	if err := old.Save(map[int64]Saved{7: {Snapshot: snap, Updated: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	c.Panel.LegacySync = ""
	c.Panel.Retry.Jitter = 0.2
	current := open()
	items, err := current.Load(0)
	if err != nil || len(items) != 1 || items[7].Snapshot.Len() != 1 {
		t.Fatal("failed to restore previous policy", err)
	}
	if err := current.Save(items); err != nil {
		t.Fatal(err)
	}
	reopened := open()
	reopened.previous = nil
	if _, err := reopened.Load(0); err != nil {
		t.Fatal(err)
	}
	c.Panel.Ports = []uint16{4001}
	if _, err := open().Load(0); err == nil {
		t.Fatal("accepted different permissions")
	}
}
