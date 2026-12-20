package app

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"mio/protocol/builtin"
	"mio/protocol/testclient"
)

func TestVLESSDecryption(t *testing.T) {
	cfg, _ := fixture(t, "vless")
	in := &cfg.Inbounds[0]
	in.TLS = nil
	in.Decryption = "none"
	if Check(cfg, builtin.Lookup) == nil {
		t.Fatal("accepted plaintext VLESS TCP")
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	in.Decryption = "mlkem768x25519plus.native.0s." + base64.RawURLEncoding.EncodeToString(private.Bytes())
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
	check(t, err)
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	secured, err := testclient.Encrypt(raw, private.PublicKey().Bytes())
	check(t, err)
	conn, err := testclient.Dial(secured, echo(t), "vless", testUUID, "")
	check(t, err)
	exchange(t, conn, []byte("extra encryption"))
	in.Decryption = "mlkem768x25519plus.native.0s.invalid"
	if Check(cfg, builtin.Lookup) == nil {
		t.Fatal("accepted invalid decryption key")
	}
	exchange(t, conn, []byte("after failed check"))
}
