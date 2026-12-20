package bittorrent

type bencode []byte

func (b *bencode) take(c byte) bool {
	if len(*b) == 0 || (*b)[0] != c {
		return false
	}
	*b = (*b)[1:]
	return true
}

func (b *bencode) number() int {
	n := 0
	for i, c := range *b {
		if c < '0' || c > '9' {
			if i == 0 || i > 1 && (*b)[0] == '0' {
				return -1
			}
			*b = (*b)[i:]
			return n
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return -1
		}
	}
	return -1
}

func (b *bencode) str() []byte {
	n := b.number()
	if n < 0 || !b.take(':') || n > len(*b) {
		return nil
	}
	s := (*b)[:n]
	*b = (*b)[n:]
	return s
}

func (b *bencode) skip(depth int) bool {
	if depth >= 6 {
		return false
	}
	if b.take('i') {
		negative := b.take('-')
		n := b.number()
		return n >= 0 && (!negative || n != 0) && b.take('e')
	}
	dict := b.take('d')
	if !dict && !b.take('l') {
		return b.str() != nil
	}
	for !b.take('e') {
		if dict && b.str() == nil || !b.skip(depth+1) {
			return false
		}
	}
	return true
}

type query struct {
	method, transaction, kind []byte
	id, target, hash, token   []byte
	port, implied             int
}

func (b *bencode) text(dst *[]byte) bool {
	if *dst != nil {
		return false
	}
	*dst = b.str()
	return *dst != nil
}

func (b *bencode) integer(dst *int) bool {
	if *dst >= 0 || !b.take('i') {
		return false
	}
	*dst = b.number()
	return *dst >= 0 && b.take('e')
}

func (b *bencode) dict(field func([]byte) bool) bool {
	if !b.take('d') {
		return false
	}
	for !b.take('e') {
		key := b.str()
		if key == nil || !field(key) {
			return false
		}
	}
	return true
}

func dht(b bencode) bool {
	q := query{port: -1, implied: -1}
	args := func(key []byte) bool {
		switch string(key) {
		case "id":
			return b.text(&q.id) && len(q.id) == 20
		case "target":
			return b.text(&q.target) && len(q.target) == 20
		case "info_hash":
			return b.text(&q.hash) && len(q.hash) == 20
		case "token":
			return b.text(&q.token)
		case "port":
			return b.integer(&q.port)
		case "implied_port":
			return b.integer(&q.implied) && q.implied <= 1
		}
		return b.skip(0)
	}
	valid := b.dict(func(key []byte) bool {
		switch string(key) {
		case "a":
			return q.id == nil && b.dict(args) && q.id != nil
		case "q":
			return b.text(&q.method)
		case "t":
			return b.text(&q.transaction)
		case "y":
			return b.text(&q.kind)
		}
		return b.skip(0)
	})
	if !valid || len(b) != 0 || q.id == nil || len(q.transaction) == 0 || string(q.kind) != "q" {
		return false
	}
	switch string(q.method) {
	case "ping":
		return true
	case "find_node":
		return q.target != nil
	case "get_peers":
		return q.hash != nil
	case "announce_peer":
		return q.hash != nil && len(q.token) != 0 && (q.port > 0 || q.implied == 1)
	}
	return false
}
