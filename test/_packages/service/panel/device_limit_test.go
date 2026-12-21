package panel

import (
	"net/netip"
	"testing"
)

func TestDeviceLimit(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("2001:db8::1")
	var u DeviceSet
	if !u.admit(first, 1, 0) || !u.admit(first, 1, 1) {
		t.Fatal("same IP charged twice")
	}
	if u.admit(other, 1, 0) {
		t.Fatal("new IP above device limit admitted")
	}
	u.leave(first)
	if u.admit(other, 1, 0) {
		t.Fatal("IP forgotten while still connected")
	}
	u.leave(first)
	if u.devices != nil {
		t.Fatal("empty device map retained")
	}
	if u.admit(other, 1, 1) {
		t.Fatal("remote count ignored")
	}
	if !u.admit(other, 1, 0) {
		t.Fatal("device slot not reclaimed")
	}
}

func TestOfflinePresence(t *testing.T) {
	alive, online, present := Presence(nil, map[int64]bool{5: true}, true)
	if alive[5] == nil || len(alive[5]) != 0 || len(online) != 1 || online[5] != 0 || len(present) != 0 {
		t.Fatal("missing explicit logout")
	}
}

func TestDeviceLimitAcrossSharedIPs(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	third := netip.MustParseAddr("2001:db8::1")
	remote := []netip.Addr{first, second}
	var u DeviceSet
	if len(remote) != 2 || !u.admitKnown(first, 2, 0, remote) || !u.admitKnown(second, 2, 0, remote) || u.admitKnown(third, 2, 0, remote) {
		t.Fatal("incorrect shared device count")
	}
	u.leave(first)
	if !u.admit(third, 2, 0) || !u.admit(second, 2, 0) || u.admit(first, 2, 0) {
		t.Fatal("device slots not recycled correctly")
	}
	u.leave(second)
	u.leave(second)
	u.leave(third)
	if u.deviceCount() != 0 || u.devices != nil || u.firstIP.IsValid() {
		t.Fatal("device retained")
	}
}
