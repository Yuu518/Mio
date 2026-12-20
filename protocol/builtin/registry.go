package builtin

import (
	"fmt"

	"mio/protocol"
	"mio/protocol/anytls"
	"mio/protocol/http"
	"mio/protocol/hysteria2"
	"mio/protocol/mieru"
	"mio/protocol/mixed"
	"mio/protocol/naive"
	"mio/protocol/shadowsocks"
	"mio/protocol/snell"
	"mio/protocol/socks"
	"mio/protocol/trojan"
	"mio/protocol/tuic"
	"mio/protocol/vless"
	"mio/protocol/vmess"
)

func Lookup(name string) (protocol.Adapter, error) {
	switch name {
	case "naive":
		return naive.Adapter{}, nil
	case "tuic":
		return tuic.Adapter{}, nil
	case "mieru":
		return mieru.Adapter{}, nil
	case "vmess":
		return vmess.Adapter{}, nil
	case "anytls":
		return anytls.Adapter{}, nil
	case "http":
		return http.Adapter{}, nil
	case "socks":
		return socks.Adapter{}, nil
	case "mixed":
		return mixed.Adapter{}, nil
	case "trojan":
		return trojan.Adapter{}, nil
	case "hysteria2":
		return hysteria2.Adapter{}, nil
	case "vless":
		return vless.Adapter{}, nil
	case "snell":
		return snell.Adapter{}, nil
	case "shadowsocks":
		return shadowsocks.Adapter{}, nil
	default:
		return nil, fmt.Errorf("unsupported inbound protocol %q", name)
	}
}
