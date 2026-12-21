package test

import (
	"testing"

	"mio"
	"mio/include"
	"mio/option"
	"mio/test/testutil"
)

func TestServerLifecycle(t *testing.T) {
	cfg, err := option.Decode([]byte("dns: {servers: [udp://127.0.0.1:53], listener: {enabled: true, listen: '127.0.0.1:0'}}"), testutil.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := mio.Check(cfg, include.Lookup); err != nil {
		t.Fatal(err)
	}
	for _, start := range []func() (*mio.Server, error){
		func() (*mio.Server, error) { return mio.Start(cfg, include.Lookup) },
		func() (*mio.Server, error) { return mio.StartContext(t.Context(), cfg, include.Lookup) },
	} {
		s, err := start()
		if err != nil {
			t.Fatal(err)
		}
		if s.Errors() == nil {
			t.Error("missing failure channel")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
