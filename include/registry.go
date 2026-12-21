package include

import (
	"fmt"

	"mio/adapter"
	"mio/constant"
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

func Lookup(name string) (adapter.Inbound, error) {
	switch name {
	case constant.TypeNaive:
		return naive.Adapter{}, nil
	case constant.TypeTUIC:
		return tuic.Adapter{}, nil
	case constant.TypeMieru:
		return mieru.Adapter{}, nil
	case constant.TypeVMess:
		return vmess.Adapter{}, nil
	case constant.TypeAnyTLS:
		return anytls.Adapter{}, nil
	case constant.TypeHTTP:
		return http.Adapter{}, nil
	case constant.TypeSocks:
		return socks.Adapter{}, nil
	case constant.TypeMixed:
		return mixed.Adapter{}, nil
	case constant.TypeTrojan:
		return trojan.Adapter{}, nil
	case constant.TypeHysteria2:
		return hysteria2.Adapter{}, nil
	case constant.TypeVLESS:
		return vless.Adapter{}, nil
	case constant.TypeSnell:
		return snell.Adapter{}, nil
	case constant.TypeShadowsocks:
		return shadowsocks.Adapter{}, nil
	default:
		return nil, fmt.Errorf("unsupported inbound protocol %q", name)
	}
}
