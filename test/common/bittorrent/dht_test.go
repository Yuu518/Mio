package bittorrent_test

import (
	"strings"
	"testing"

	"mio/common/bittorrent"
)

const ping = "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"

func TestDHT(t *testing.T) {
	for _, data := range []string{
		ping,
		"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz1234564:wantl2:n42:n6ee1:q9:find_node1:t2:aa1:v4:LT011:y1:qe",
		"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe",
		"d1:ad2:id20:abcdefghij012345678912:implied_porti1e9:info_hash20:mnopqrstuvwxyz1234564:porti6881e5:token8:aoeusnthe1:q13:announce_peer1:t2:aa1:y1:qe",
		"d1:y1:q1:t2:\x00\xff1:q4:ping1:ad2:id20:abcdefghij0123456789e2:roi1ee",
	} {
		if !bittorrent.Packet([]byte(data)) {
			t.Errorf("missed %q", data)
		}
		for i := range data {
			if bittorrent.Packet([]byte(data[:i])) {
				t.Fatalf("accepted incomplete query %q", data[:i])
			}
		}
	}
}

func TestUnrelatedBencode(t *testing.T) {
	for _, data := range []string{
		"d4:ping20:abcdefghij0123456789e",
		"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:y1:qe",
		strings.Replace(ping, "1:y1:q", "1:y1:r", 1),
		strings.Replace(ping, "4:ping", "9:find_node", 1),
		strings.Replace(ping, "4:ping", "9:get_peers", 1),
		strings.Replace(ping, "4:ping", "4:pong", 1),
		strings.Replace(ping, "20:a", "19:", 1),
		strings.Replace(ping, "20:a", "99999999999999999999:a", 1),
		strings.Replace(ping, "1:t", "1:t2:bb1:t", 1),
		strings.Replace(ping, "1:t", "1:z"+strings.Repeat("l", 100)+strings.Repeat("e", 100)+"1:t", 1),
		ping + "e",
		"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz1234564:porti6881ee1:q13:announce_peer1:t2:aa1:y1:qe",
	} {
		if bittorrent.Packet([]byte(data)) {
			t.Errorf("blocked %q", data)
		}
	}
}
