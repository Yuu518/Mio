package panel

import (
	"net/netip"
	"slices"
)

type deviceKey struct {
	panel string
	user  int64
}

type DeviceSet struct {
	key       deviceKey
	firstIP   netip.Addr
	firstRefs int
	devices   map[netip.Addr]int
}

type DeviceTracker map[deviceKey]*DeviceSet

func (d *DeviceTracker) Admit(panel string, id int64, ip netip.Addr, limit, count int, remote []netip.Addr) *DeviceSet {
	key := deviceKey{panel, id}
	set, exists := (*d)[key]
	if !exists {
		set = &DeviceSet{key: key}
	}
	if !set.admitKnown(ip, limit, count, remote) {
		return nil
	}
	if !exists {
		if *d == nil {
			*d = make(DeviceTracker)
		}
		(*d)[key] = set
	}
	return set
}

func (d DeviceTracker) Release(set *DeviceSet, ip netip.Addr) {
	set.leave(ip)
	if set.deviceCount() == 0 {
		delete(d, set.key)
	}
}

func (u *DeviceSet) admit(ip netip.Addr, limit, reported int) bool {
	if u.firstRefs != 0 && u.firstIP == ip {
		u.firstRefs++
		return true
	}
	if u.devices[ip] != 0 {
		u.devices[ip]++
		return true
	}
	if limit > 0 && max(u.deviceCount(), reported) >= limit {
		return false
	}
	if u.firstRefs == 0 {
		u.firstIP, u.firstRefs = ip, 1
		return true
	}
	if u.devices == nil {
		u.devices = map[netip.Addr]int{}
	}
	u.devices[ip]++
	return true
}

func (u *DeviceSet) deviceCount() int {
	if u.firstRefs > 0 {
		return len(u.devices) + 1
	}
	return len(u.devices)
}

func (u *DeviceSet) leave(ip netip.Addr) {
	if u.firstRefs > 0 && u.firstIP == ip {
		u.firstRefs--
		if u.firstRefs == 0 {
			u.firstIP = netip.Addr{}
		}
		return
	}
	u.devices[ip]--
	if u.devices[ip] == 0 {
		delete(u.devices, ip)
	}
	if len(u.devices) == 0 {
		u.devices = nil
	}
}

func (u *DeviceSet) admitKnown(ip netip.Addr, limit, count int, remote []netip.Addr) bool {
	if limit <= 0 || remote == nil {
		return u.admit(ip, limit, count)
	}
	known := func(v netip.Addr) bool { return u.firstRefs > 0 && u.firstIP == v || u.devices[v] > 0 }
	if !known(ip) && !slices.Contains(remote, ip) {
		total := u.deviceCount()
		for _, v := range remote {
			if !known(v) {
				total++
			}
		}
		if total >= limit {
			return false
		}
	}
	return u.admit(ip, 0, 0)
}
