package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"

	"mio/option"
)

func ECHKeys(opt *option.TLS) ([]tls.EncryptedClientHelloKey, error) {
	raw := opt.ECH
	if len(raw) == 0 && opt.ECHFile == "" {
		return nil, nil
	}
	if len(raw) == 0 {
		var err error
		raw, err = option.ReadFile(opt.ECHFile, 1<<20)
		if err != nil {
			return nil, err
		}
	}
	block, rest := pem.Decode(raw)
	invalid := errors.New("invalid ECH KEYS bundle")
	if block == nil || block.Type != "ECH KEYS" || len(bytes.TrimSpace(rest)) != 0 || len(block.Bytes) == 0 {
		return nil, invalid
	}
	data := block.Bytes
	next := func() []byte {
		if len(data) < 2 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(data))
		if n == 0 || n > len(data)-2 {
			return nil
		}
		b := data[2 : 2+n]
		data = data[2+n:]
		return b
	}
	var keys []tls.EncryptedClientHelloKey
	for len(data) > 0 {
		secret, entry := next(), next()
		if len(secret) == 0 || len(entry) < 41 || binary.BigEndian.Uint16(entry) != 0xfe0d || int(binary.BigEndian.Uint16(entry[2:])) != len(entry)-4 || binary.BigEndian.Uint16(entry[5:]) != 32 || binary.BigEndian.Uint16(entry[7:]) != 32 {
			return nil, invalid
		}
		private, err := ecdh.X25519().NewPrivateKey(secret)
		if err != nil || !bytes.Equal(private.PublicKey().Bytes(), entry[9:41]) {
			return nil, invalid
		}
		keys = append(keys, tls.EncryptedClientHelloKey{Config: entry, PrivateKey: secret, SendAsRetry: true})
	}
	return keys, nil
}
