package kv

import (
	"bytes"
	"iter"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

type DB struct{ db *bolt.DB }
type Tx struct{ tx *bolt.Tx }
type Bucket struct{ b *bolt.Bucket }

func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	return &DB{db}, nil
}

func (db *DB) Close() error { return db.db.Close() }
func (db *DB) View(fn func(*Tx) error) error {
	return db.db.View(func(tx *bolt.Tx) error { return fn(&Tx{tx}) })
}
func (db *DB) Update(fn func(*Tx) error) error {
	return db.db.Update(func(tx *bolt.Tx) error { return fn(&Tx{tx}) })
}

func (tx *Tx) Ensure(name []byte) (*Bucket, error) {
	b, err := tx.tx.CreateBucketIfNotExists(name)
	if err != nil {
		return nil, err
	}
	return &Bucket{b}, nil
}
func (tx *Tx) Bucket(name []byte) *Bucket {
	b := tx.tx.Bucket(name)
	if b == nil {
		return nil
	}
	return &Bucket{b}
}
func (b *Bucket) Get(key []byte) []byte       { return b.b.Get(key) }
func (b *Bucket) Put(key, value []byte) error { return b.b.Put(key, value) }
func (b *Bucket) Delete(key []byte) error     { return b.b.Delete(key) }
func (b *Bucket) Prefix(prefix []byte) iter.Seq2[[]byte, []byte] {
	return b.scan(prefix, prefix)
}
func (b *Bucket) From(start []byte) iter.Seq2[[]byte, []byte] {
	return b.scan(start, nil)
}
func (b *Bucket) scan(start, prefix []byte) iter.Seq2[[]byte, []byte] {
	return func(yield func([]byte, []byte) bool) {
		cur := b.b.Cursor()
		for k, v := cur.Seek(start); k != nil && bytes.HasPrefix(k, prefix); k, v = cur.Next() {
			if !yield(k, v) {
				return
			}
		}
	}
}
