package sip003

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"mio/option"
)

func TestPluginProcess(t *testing.T) {
	if os.Getenv("SS_PLUGIN_OPTIONS") != "mio-local-test" {
		return
	}
	address := func(side string) string {
		return net.JoinHostPort(os.Getenv("SS_"+side+"_HOST"), os.Getenv("SS_"+side+"_PORT"))
	}
	l, err := net.Listen("tcp", address("REMOTE"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dst, err := net.Dial("tcp", address("LOCAL"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	io.Copy(dst, c)
}

func TestListener(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	plugin, err := Listen(t.Context(), addr, option.Plugin{Path: path, Options: "mio-local-test", Args: []string{"-test.run=^TestPluginProcess$"}})
	if err != nil {
		t.Fatal(err)
	}
	defer plugin.Close()
	var c net.Conn
	for stop := time.Now().Add(4 * time.Second); time.Now().Before(stop); {
		c, err = net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	timer := time.AfterFunc(4*time.Second, func() { plugin.Close() })
	defer timer.Stop()
	inner, err := plugin.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	inner.SetDeadline(time.Now().Add(time.Second))
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(inner, b); err != nil || string(b) != "ping" {
		t.Fatalf("forward failed %v", err)
	}
}
