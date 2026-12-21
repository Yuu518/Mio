package expiringmap

import (
	"testing"
	"time"
)

func TestActiveExpiryAndRenewal(t *testing.T) {
	m := New[int, int]()
	defer m.Close()
	until := time.Now().Add(50 * time.Millisecond)
	for i := range 3000 {
		m.Set(i, i, until)
	}
	m.Set(1, 42, time.Now().Add(5*time.Second))
	end := time.Now().Add(3 * time.Second)
	for {
		m.mu.Lock()
		n, capQ := len(m.items), cap(m.order)
		m.mu.Unlock()
		if n == 1 && capQ <= 256 {
			break
		}
		if time.Now().After(end) {
			t.Fatal(n, capQ)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if v, ok := m.Get(1); !ok || v != 42 {
		t.Fatal("renewed item removed")
	}
	m.Set(1, 9, time.Now().Add(-time.Second))
	if _, ok := m.Get(1); ok {
		t.Fatal("expired entry still visible")
	}
	m.Close()
	m.Set(5, 1, time.Now().Add(time.Hour))
	if _, ok := m.Get(5); ok {
		t.Fatal("closed map reused")
	}
}

func TestShrinkOnNonRootDeletion(t *testing.T) {
	m := New[int, int]()
	defer m.Close()
	until := time.Now().Add(time.Hour)
	for i := range 4096 {
		m.Set(i, i, until.Add(time.Duration(i)))
	}
	for i := 1; i < 4096; i++ {
		m.Delete(i)
	}
	end := time.Now().Add(time.Second)
	for {
		m.mu.Lock()
		size := cap(m.order)
		m.mu.Unlock()
		if size <= 256 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("retained heap capacity %d", size)
		}
		time.Sleep(time.Millisecond)
	}
	if _, ok := m.Get(0); !ok {
		t.Fatal("live entry removed")
	}
}
