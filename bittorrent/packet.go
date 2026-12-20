package bittorrent

import "encoding/binary"

func Packet(p []byte) bool {
	if len(p) < 16 {
		return false
	}
	switch p[0] {
	case 0:
		return binary.BigEndian.Uint64(p) == 0x41727101980 && binary.BigEndian.Uint32(p[8:]) == 0
	case 0x41, 0x01:
		return utp(p)
	case 'd':
		return len(p) >= 55 && len(p) <= 4096 && p[len(p)-1] == 'e' && dht(p)
	}
	return false
}

func utp(p []byte) bool {
	syn := p[0] == 0x41
	if syn {
		if len(p) < 20 || binary.BigEndian.Uint32(p[8:]) != 0 || binary.BigEndian.Uint32(p[12:]) == 0 || binary.BigEndian.Uint16(p[18:]) != 0 {
			return false
		}
	} else if len(p) < 20+len(handshake) {
		return false
	}
	ext := p[1]
	p = p[20:]
	for ext != 0 {
		if len(p) < 2 {
			return false
		}
		n := int(p[1])
		switch ext {
		case 1:
			if n == 0 || n%4 != 0 {
				return false
			}
		case 2:
			if n != 8 {
				return false
			}
		default:
			return false
		}
		if n > len(p)-2 {
			return false
		}
		ext, p = p[0], p[2+n:]
	}
	if syn {
		return len(p) == 0
	}
	return len(p) >= len(handshake) && string(p[:len(handshake)]) == handshake
}
