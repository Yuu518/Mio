package bittorrent_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"mio/common/bittorrent"
)

func TestPacket(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		block      bool
	}{
		{"tracker", "00000417271019800000000078e90560", true},
		{"other action", "00000417271019800000000178e90560", false},
		{"syn", "410077ef0b1fb1f60000000000040000c2330000", true},
		{"data with handshake", "01001ecb6817f2805d044fd700100000dbd0302913426974546f7272656e742070726f746f636f6c", true},
		{"extended syn", "410277ef0b1fb1f60000000000040000c233000000080000000000000000", true},
		{"truncated extension", "410277ef0b1fb1f60000000000040000c233000000080000", false},
		{"unknown extension", "410377ef0b1fb1f60000000000040000c2330000000400000000", false},
		{"dns", "010001000001000000000000076578616d706c6503636f6d0000010001", false},
		{"short dns", "41000100000100000000000002636e0000010001", false},
		{"stun", "000100002112a442310000000000000000000000", false},
		{"quic short", "410077ef0b1fb1f65cc7a66b00040000c2330000", false},
		{"quic long", "c100000001088b8394c8f03e515708123456789012345600", false},
		{"unrelated data", "010077ef0b1fb1f60000000000040000c233000001020304", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := hex.DecodeString(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if bittorrent.Packet(p) != tc.block {
				t.Fatal("incorrect packet classification")
			}
			for i := range p {
				if bittorrent.Packet(p[:i]) {
					t.Fatalf("accepted %d byte prefix", i)
				}
			}
		})
	}
	if bittorrent.Packet(append([]byte{1}, bytes.Repeat([]byte{0}, 147)...)) {
		t.Fatal("blocked WireGuard handshake")
	}
}

func FuzzPacket(f *testing.F) {
	f.Add([]byte(ping))
	f.Add([]byte("d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e1:q9:find_node1:t2:aa1:y1:qe"))
	f.Add([]byte("\x41\x02\x77\xef\x0b\x1f\xb1\xf6\x00\x00\x00\x00\x00\x04\x00\x00\xc2\x33\x00\x00\x00\x08abcdefgh"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if bittorrent.Packet(data) && len(data) < 16 {
			t.Fatal("blocked a short datagram")
		}
	})
}

func BenchmarkPacket(b *testing.B) {
	for _, tc := range []struct {
		name  string
		data  []byte
		block bool
	}{
		{"QUIC", bytes.Repeat([]byte{0x41}, 1200), false},
		{"DNS", []byte("\x01\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"), false},
		{"DHT", []byte(ping), true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if bittorrent.Packet(tc.data) != tc.block {
					b.Fatal("incorrect packet classification")
				}
			}
		})
	}
}
