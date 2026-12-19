package xboard

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mio/adapter/kv"
	"mio/config"
	"mio/testutil"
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
	current := &Snapshot{Member: Member{7, "snell"}, Inbound: config.Inbound{Protocol: "snell"}}
	if err := c.reconcile(current, nil, []account{{ID: 1, UUID: uid}, {ID: 2, UUID: "bbbbbbbb-aaaa-4aaa-bbbb-aaaaaaaaaaaa"}}, 10); err != nil {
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
		`{"action":"add","users":[{"id":2,"uuid":"bbbbbbbb-aaaa-4aaa-bbbb-aaaaaaaaaaaa","speed_limit":4,"device_limit":3}]}`,
		`{"action":"add","users":[{"id":2,"uuid":"cccccccc-aaaa-4aaa-bbbb-aaaaaaaaaaaa"}]}`,
		`{"action":"remove","users":[{"id":2}]}`,
		`{"action":"add","users":[{"id":3,"uuid":"aaaaaaaa-bbbb-4aaa-bbbb-aaaaaaaaaaaa"}]}`,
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

func TestMigrateUserCache(t *testing.T) {
	for _, split := range []bool{false, true} {
		c, a := setupArchive(t)
		s := &Snapshot{Member: Member{7, "snell"}, Inbound: config.Inbound{Protocol: "snell"}}
		accountList := []account{{ID: 1, UUID: uid, Devices: 2, Speed: 10}}
		saved := map[string]any{"Member": s.Member, "Inbound": s.Inbound}
		node := map[string]any{"Snapshot": saved, "Updated": time.Now()}
		nodes := map[string]any{"7": node}
		var data any = nodes
		var encrypted []byte
		if split {
			data = map[string]any{"Nodes": nodes}
			list := legacyUsers{Accounts: accountList, Passwords: map[int64]string{1: uid}, Limits: map[int64]int{1: 2}}
			raw, err := json.Marshal(list)
			if err != nil {
				t.Fatal(err)
			}
			digest := [32]byte{1, 2, 3}
			node["Digest"] = digest
			aad := append(binary.BigEndian.AppendUint64(a.aad[:], 7), digest[:]...)
			encrypted = a.aead.Seal(nil, nil, raw, aad)
		} else {
			saved["Accounts"] = accountList
			saved["Credentials"] = map[string]any{"Users": map[int64]string{1: uid}}
			saved["Limits"] = map[int64]int{1: 2}
		}
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.db.Update(func(tx *kv.Tx) error {
			b, err := tx.Ensure(archiveBucket)
			if err != nil {
				return err
			}
			if split {
				if err = b.Put(a.nodeKey(7), encrypted); err != nil {
					return err
				}
			}
			return b.Put(a.key[:], a.aead.Seal(nil, nil, raw, a.aad[:]))
		}); err != nil {
			t.Fatal(err)
		}
		items, err := a.Load(0)
		if err != nil || !a.NeedsMigration() {
			t.Fatal("expected legacy snapshot", err)
		}
		if err = a.Save(items); err != nil {
			t.Fatal(err)
		}
		a, err = c.Archive(a.db)
		if err != nil {
			t.Fatal(err)
		}
		items, err = a.Load(0)
		if err != nil || a.NeedsMigration() {
			t.Fatal("migration failed", err)
		}
		user := items[7].Snapshot.User(1)
		if user.Password != uid || user.Limit != 2 || user.Account.Speed != 10 || len(userBytes(t, a, 1)) == 0 {
			t.Fatal("lost migrated user")
		}
	}
}

func benchmarkUsers(size int) *Snapshot {
	snap := &Snapshot{Member: Member{7, "snell"}, Inbound: config.Inbound{Protocol: "snell"}}
	e := snap.edit()
	for id := int64(1); id <= int64(size); id++ {
		key := fmt.Sprintf("aaaaaaaa-bbbb-4aaa-bbbb-%012d", id)
		e.set(id, User{Account: account{ID: id, UUID: key}, Password: key})
	}
	e.finish(snap)
	return snap
}

func BenchmarkUserDelta(b *testing.B) {
	for _, size := range []int{1000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c := new(Client)
			snap := benchmarkUsers(size)
			ev := Event{ID: 7, Data: []byte("{\"action\":\"add\",\"users\":[{\"id\":2,\"uuid\":\"aaaaaaaa-bbbb-4aaa-bbbb-000000000002\",\"speed_limit\":10}]}")}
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
			c := &Client{Panel: config.Panel{TokenFile: token}, prefix: "bench"}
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
