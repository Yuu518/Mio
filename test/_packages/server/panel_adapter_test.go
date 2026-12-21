package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mio/include"
	"mio/option"
	"mio/service/panel/xboard"
)

func panelCredentialProtocol(kind string) string {
	switch kind {
	case "shadowsocks":
		return "ss2022_aes128"
	case "hysteria":
		return "hysteria2"
	default:
		return kind
	}
}

func panelCredential(kind, key string) string {
	switch kind {
	case "snell":
		return fmt.Sprintf(`{"psk":"%s"}`, key)
	case "shadowsocks":
		return `{"key":"QUJDREVGR0hJSktMTU5PUA=="}`
	case "vmess", "vless":
		return fmt.Sprintf(`{"uuid":"%s"}`, key)
	case "tuic":
		return fmt.Sprintf(`{"uuid":"%s","password":"distinct-password"}`, key)
	case "socks", "http", "mieru", "naive":
		return fmt.Sprintf(`{"username":"user-%s","password":"%s"}`, key, key)
	default:
		return fmt.Sprintf(`{"password":"%s"}`, key)
	}
}

func TestXBoardAdapterMatrix(t *testing.T) {
	seed, _ := fixture(t, "vless")
	token := filepath.Join(filepath.Dir(seed.Inbounds[0].Users[0].UUID), "token")
	check(t, os.WriteFile(token, []byte("test-token"), 0600))
	for kind, extra := range map[string]string{
		"snell":       `"version":6,"mode":"default","multi_user_authentication":"psk"`,
		"hysteria":    `"version":2,"up_mbps":0,"down_mbps":0,"obfs":null`,
		"tuic":        `"version":5,"auth_timeout":"3s","heartbeat":"3s","alpn":["h3"],"congestion_control":"bbr"`,
		"vless":       `"tls":1,"flow":"xtls-rprx-vision"`,
		"vmess":       `"tls":1,"network":"ws","networkSettings":{"path":"/test","headers":{"Host":"example.org"}}`,
		"trojan":      `"tls":1,"network":"grpc","networkSettings":{"serviceName":"example"}`,
		"shadowsocks": `"cipher":"2022-blake3-aes-128-gcm","server_key":"MDEyMzQ1Njc4OWFiY2RlZg=="`,
		"socks":       `"tls":0`, "http": `"tls":1`, "naive": `"tls":1`,
		"anytls": `"padding_scheme":null`,
		"mieru":  `"transport":"TCP","traffic_pattern":null`,
	} {
		t.Run(kind, func(t *testing.T) {
			panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/config":
					fmt.Fprintf(w, `{"node_config":{"protocol":"%s","listen_ip":"::","server_port":9443,%s},"capabilities":{"report_ack":true,"report_parts":true}}`, kind, extra)
				case "/api/v2/server/user":
					fmt.Fprintf(w, `{"credential_protocol":"%s","users":[{"id":7,"revision":1,"credential":%s,"speed_limit":10,"device_limit":0}]}`, panelCredentialProtocol(kind), panelCredential(kind, testUUID))
				default:
					http.NotFound(w, r)
				}
			}))
			defer panel.Close()
			name := kind
			if name == "hysteria" {
				name = "hysteria2"
			}
			client, err := xboard.New(option.Panel{Name: "test", Mode: "node", NodeID: 1, Version: 2, URL: panel.URL, TokenFile: token, Protocols: []string{name}, TLS: seed.Inbounds[0].TLS, Timeout: time.Second})
			check(t, err)
			defer client.Close()
			result, err := client.Fetch(t.Context(), xboard.Member{ID: 1, Type: kind}, nil, 50)
			check(t, err)
			if result.Inbound.Protocol != name || result.Inbound.Listen != "[::]:9443" {
				t.Fatal(result.Inbound.Protocol, result.Inbound.Listen)
			}
			adapter, err := include.Lookup(name)
			check(t, err)
			n, err := makeNode(result.Inbound, result.Credentials, nil, adapter, result)
			check(t, err)
			if n.users.Get(7) == nil || n.users.Get(7).settings.up != 1250000 {
				t.Fatal("user mapping")
			}
		})
	}
}
