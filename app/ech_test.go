package app

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"testing"
	"time"

	"mio/protocol/builtin"
)

func TestECHHandshake(t *testing.T) {
	cfg, tc := fixture(t, "vless")
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	field := func(data []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	}
	inner := append([]byte{1, 0, 32}, field(secret.PublicKey().Bytes())...)
	inner = append(inner, field([]byte{0, 1, 0, 1})...)
	host := "public.example.org"
	inner = append(inner, 0, byte(len(host)))
	inner = append(inner, host...)
	inner = append(inner, 0, 0)
	entry := append([]byte{0xfe, 0x0d}, field(inner)...)
	opt := cfg.Inbounds[0].TLS
	opt.ECH = pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: append(field(secret.Bytes()), field(entry)...)})
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	tc.ServerName = "example.com"
	tc.MinVersion = tls.VersionTLS13
	tc.EncryptedClientHelloConfigList = field(entry)
	conn, err := tls.Dial("tcp", s.listeners[loopback].Addr().String(), tc)
	check(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if !conn.ConnectionState().ECHAccepted {
		t.Fatal("ECH rejected")
	}
	opt.ECH = []byte("invalid")
	if Check(cfg, builtin.Lookup) == nil {
		t.Fatal("broken ECH bundle accepted")
	}
}
