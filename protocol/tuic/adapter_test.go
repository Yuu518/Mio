package tuic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	tuic "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

func TestTUIC(t *testing.T) {
	const key = "b287d55e-43d7-4017-9a63-8c9a919089c0"
	ts := httptest.NewTLSServer(nil)
	pair := ts.TLS.Certificates[0]
	ts.Close()
	roots := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr()
	pc.Close()
	in := config.Inbound{Protocol: "tuic", Version: 5, TLS: &config.TLS{}, Listen: addr.String()}
	service, err := (Adapter{}).New(in, protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key, Secret: "tuic-password"}}}, protocol.Handle{})
	if err != nil {
		t.Fatal(err)
	}
	host := protocol.Host{Context: t.Context(), Idle: time.Second * 5, Certificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }, Stream: func(ctx context.Context, id int64, src netip.Addr, c net.Conn, dst protocol.Destination) error {
		if id != 7 || dst.Port != 8088 {
			t.Error(id, dst)
		}
		_, err := io.Copy(c, c)
		return err
	}}
	l, err := service.Managed(host)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var uuid [16]byte
	hex.Decode(uuid[:], []byte(strings.ReplaceAll(key, "-", "")))
	tc := &singbridge.TLSConfig{Config: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h3"}}}
	cli, err := tuic.NewClient(tuic.ClientOptions{Context: t.Context(), Dialer: N.SystemDialer, ServerAddress: M.SocksaddrFromNet(addr), TLSConfig: tc, UUID: uuid, Password: "tuic-password", Heartbeat: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.CloseWithError(net.ErrClosed)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c, err := cli.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:8088"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err = io.ReadFull(c, data); err != nil || string(data) != "echo" {
		t.Fatal(err, data)
	}
}
