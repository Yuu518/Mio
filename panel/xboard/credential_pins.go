package xboard

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"

	"mio/adapter/kv"
)

var credentialBucket = []byte("xboard-credential-protocol-v1")

type protocolPins struct {
	db    *kv.DB
	panel [32]byte
	nodes sync.Map
}

func (p *protocolPins) init(db *kv.DB, prefix string) error {
	if db == nil {
		return nil
	}
	p.db = db
	p.panel = sha256.Sum256([]byte(prefix))
	return db.View(func(tx *kv.Tx) error {
		if b := tx.Bucket(credentialBucket); b != nil {
			for key := range b.Prefix(p.panel[:]) {
				if len(key) != 40 {
					return errors.New("invalid XBoard protocol marker")
				}
				p.nodes.Store(int64(binary.BigEndian.Uint64(key[32:])), true)
			}
		}
		return nil
	})
}

func (p *protocolPins) modern(id int64) bool {
	_, ok := p.nodes.Load(id)
	return ok
}

func (p *protocolPins) confirm(id int64) error {
	if p.modern(id) {
		return nil
	}
	if p.db != nil {
		key := binary.BigEndian.AppendUint64(p.panel[:], uint64(id))
		if err := p.db.Update(func(tx *kv.Tx) error {
			b, err := tx.Ensure(credentialBucket)
			if err != nil {
				return err
			}
			return b.Put(key, []byte{1})
		}); err != nil {
			return err
		}
	}
	p.nodes.Store(id, true)
	return nil
}
