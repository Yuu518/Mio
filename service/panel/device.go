package panel

import (
	"net/netip"
)

type Device struct {
	User int64
	IP   netip.Addr
}

func Presence(active []Device, previous map[int64]bool, devices bool) (map[int64][]string, map[int64]int, map[int64]bool) {
	online := map[int64]int{}
	seen := map[Device]bool{}
	alive := map[int64][]string{}
	present := map[int64]bool{}
	for _, d := range active {
		online[d.User]++
		present[d.User] = true
		if devices && !seen[d] {
			alive[d.User] = append(alive[d.User], d.IP.String())
			seen[d] = true
		}
	}
	for id := range previous {
		if !present[id] {
			alive[id] = []string{}
			online[id] = 0
		}
	}
	return alive, online, present
}
