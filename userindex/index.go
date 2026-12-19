package userindex

import (
	"hash/maphash"
	"iter"
	"maps"
)

var seed = maphash.MakeSeed()

type bucket[K comparable, V comparable] struct {
	items map[K]V
}
type branch[K comparable, V comparable] [64]*bucket[K, V]
type root[K comparable, V comparable] [64]*branch[K, V]

type Index[K comparable, V comparable] struct {
	root  *root[K, V]
	count int
}

func (x Index[K, V]) Len() int { return x.count }

func position[K comparable](key K) (uint64, uint64) {
	h := maphash.Comparable(seed, key)
	return h >> 58, (h >> 52) & 63
}

func (x Index[K, V]) Get(key K) V {
	i, j := position(key)
	if x.root != nil && x.root[i] != nil && x.root[i][j] != nil {
		return x.root[i][j].items[key]
	}
	var zero V
	return zero
}

func (x Index[K, V]) All() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		if x.root == nil {
			return
		}
		for _, b := range x.root {
			if b == nil {
				continue
			}
			for _, leaf := range b {
				if leaf == nil {
					continue
				}
				for key, v := range leaf.items {
					if !yield(key, v) {
						return
					}
				}
			}
		}
	}
}

func (x Index[K, V]) Diff(old Index[K, V], visit func(K, V, V) error) error {
	if old.root == x.root {
		return nil
	}
	var zero V
	for i := range 64 {
		var a, b *branch[K, V]
		if old.root != nil {
			a = old.root[i]
		}
		if x.root != nil {
			b = x.root[i]
		}
		if a == b {
			continue
		}
		for j := range 64 {
			var before, after *bucket[K, V]
			if a != nil {
				before = a[j]
			}
			if b != nil {
				after = b[j]
			}
			if before == after {
				continue
			}
			var left, right map[K]V
			if before != nil {
				left = before.items
			}
			if after != nil {
				right = after.items
			}
			for k, v := range left {
				if next := right[k]; next != v {
					if err := visit(k, v, next); err != nil {
						return err
					}
				}
			}
			for k, v := range right {
				if _, ok := left[k]; !ok {
					if err := visit(k, zero, v); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

type Editor[K comparable, V comparable] struct {
	old     Index[K, V]
	next    Index[K, V]
	touched [64]uint64
}

func (x Index[K, V]) Edit() Editor[K, V] { return Editor[K, V]{old: x, next: x} }

func (e *Editor[K, V]) Get(key K) V { return e.next.Get(key) }

func (e *Editor[K, V]) Set(key K, v V) {
	var zero V
	previous := e.next.Get(key)
	if previous == v {
		return
	}
	if e.next.root == e.old.root {
		r := new(root[K, V])
		if e.old.root != nil {
			*r = *e.old.root
		}
		e.next.root = r
	}
	i, j := position(key)
	r := e.next.root
	if e.touched[i] == 0 {
		b := new(branch[K, V])
		if r[i] != nil {
			*b = *r[i]
		}
		r[i] = b
	}
	b := r[i]
	bit := uint64(1) << j
	if e.touched[i]&bit == 0 {
		if b[j] != nil {
			b[j] = &bucket[K, V]{maps.Clone(b[j].items)}
		}
		e.touched[i] |= bit
	}
	if v == zero {
		delete(b[j].items, key)
		if len(b[j].items) == 0 {
			b[j] = nil
		}
		e.next.count--
		return
	}
	if b[j] == nil {
		b[j] = &bucket[K, V]{make(map[K]V)}
	}
	b[j].items[key] = v
	if previous == zero {
		e.next.count++
	}
}

func (e *Editor[K, V]) Finish() Index[K, V] {
	x := e.next
	if x.count == 0 {
		x.root = nil
	}
	*e = x.Edit()
	return x
}
