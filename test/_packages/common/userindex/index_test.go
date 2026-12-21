package userindex

import (
	"errors"
	"maps"
	"math/rand/v2"
	"testing"
)

func TestEditsAndDiff(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 9))
	var index Index[int, int]
	expected := map[int]int{}
	for round := range 80 {
		before := maps.Clone(expected)
		edit := index.Edit()
		for range 200 {
			id := rng.IntN(2048)
			value := rng.IntN(9)
			edit.Set(id, value)
			if value == 0 {
				delete(expected, id)
			} else {
				expected[id] = value
			}
		}
		next := edit.Finish()
		edit.Set(0, 100)
		if index.Len() != len(before) || next.Len() != len(expected) || !maps.Equal(maps.Collect(index.All()), before) || !maps.Equal(maps.Collect(next.All()), expected) {
			t.Fatal("snapshot modified", round)
		}
		err := next.Diff(index, func(id, old, value int) error {
			if old == value || before[id] != old || expected[id] != value {
				return errors.New("incorrect difference")
			}
			if value == 0 {
				delete(before, id)
			} else {
				before[id] = value
			}
			return nil
		})
		if err != nil || !maps.Equal(before, expected) {
			t.Fatal("incomplete diff", round, err)
		}
		index = next
	}
	next := index.Edit()
	for id, v := range index.All() {
		next.Set(id, v)
	}
	if next.Finish() != index {
		t.Fatal("no-op edits changed the index")
	}
	for id := range index.All() {
		next.Set(id, 0)
	}
	if next.Finish().root != nil {
		t.Fatal("empty index retained")
	}
}

func TestSingleEditSharesBranches(t *testing.T) {
	var index Index[int, int]
	edit := index.Edit()
	for i := 1; i <= 100000; i++ {
		edit.Set(i, i)
	}
	before := edit.Finish()
	edit.Set(42, 100001)
	after := edit.Finish()
	branches, buckets := 0, 0
	for i, b := range after.root {
		if b == before.root[i] {
			continue
		}
		branches++
		for j, leaf := range b {
			if leaf != before.root[i][j] {
				buckets++
			}
		}
	}
	if branches != 1 || buckets != 1 || before.Get(42) != 42 || after.Get(42) != 100001 {
		t.Fatal(branches, buckets)
	}
}
