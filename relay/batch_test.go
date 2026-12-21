package relay

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"

	"mio/protocol"
)

type batchChunk struct {
	data     []byte
	released *int
}

func (c *batchChunk) Bytes() []byte { return c.data }
func (c *batchChunk) Release()      { *c.released++ }

type batchReader struct {
	steps    []batchStep
	pos      int
	released int
}

type batchStep struct {
	ready bool
	data  []byte
	err   error
}

func (r *batchReader) ReadChunk() (protocol.Buffer, error) {
	if r.pos >= len(r.steps) {
		return nil, io.EOF
	}
	s := r.steps[r.pos]
	r.pos++
	if s.data == nil {
		return nil, s.err
	}
	return &batchChunk{data: s.data, released: &r.released}, s.err
}

func (r *batchReader) TryReadChunk() (protocol.Buffer, error) {
	if r.pos >= len(r.steps) || !r.steps[r.pos].ready {
		return nil, nil
	}
	return r.ReadChunk()
}

func BenchmarkSingleChunkUpload(b *testing.B) {
	src := &chunkSource{data: make([]byte, 16<<10)}
	dst := new(sizedConn)
	var buffers Buffers
	var count atomic.Uint64
	var active atomic.Int64
	var bw Bandwidth
	d := direction{&count, &bw.up, &active, new(uint64)}
	b.ReportAllocs()
	for b.Loop() {
		if err := buffers.forwardChunks(b.Context(), src, dst, d, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestForwardChunksBatchAndEmpty(t *testing.T) {
	send, recv := pair(t)
	src := &batchReader{steps: []batchStep{
		{ready: true, data: []byte("first-")},
		{ready: true, data: []byte("second-")},
		{ready: true, data: []byte("third-")},
		{ready: true, data: []byte{}},
		{ready: false, data: []byte{}},
		{ready: false, data: []byte("tail"), err: io.EOF},
	}}
	want := []byte("first-second-third-tail")
	gotCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(want))
		_, err := io.ReadFull(recv, buf)
		gotCh <- buf
		errCh <- err
	}()

	var count atomic.Uint64
	var active atomic.Int64
	var bw Bandwidth
	total := new(uint64)
	up := direction{&count, &bw.up, &active, total}
	var buffers Buffers
	if err := buffers.forwardChunks(t.Context(), src, send, up, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got := <-gotCh
	wantBytes := uint64(len(want))
	if !bytes.Equal(got, want) || count.Load() != wantBytes || *total != wantBytes || src.released != len(src.steps) || buffers.chunkReaders.Load() != 0 {
		t.Fatal(string(got), count.Load(), *total, src.released, buffers.chunkReaders.Load())
	}
}
