package testclient

import (
	"net"

	"github.com/xtls/xray-core/proxy/vless/encryption"
)

func Encrypt(c net.Conn, public []byte) (net.Conn, error) {
	client := new(encryption.ClientInstance)
	if err := client.Init([][]byte{public}, 0, 0, ""); err != nil {
		return nil, err
	}
	return client.Handshake(c)
}
