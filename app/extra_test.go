package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"mio/protocol/builtin"
	"mio/protocol/testclient"
)

func TestAdditionalProtocols(t *testing.T) {
	for _, kind := range []string{"vmess", "anytls", "http", "socks", "trojan", "naive", "mieru-tcp", "mieru-udp"} {
		t.Run(kind, func(t *testing.T) {
			cfg, tc := fixture(t, "vless")
			in := &cfg.Inbounds[0]
			in.Protocol = kind
			if kind != "vmess" {
				in.Users[0].Password = in.Users[0].UUID
				in.Users[0].UUID = ""
			}
			if strings.HasPrefix(kind, "mieru-") {
				ln, err := net.Listen("tcp", loopback)
				check(t, err)
				in.Protocol = "mieru"
				in.Transport = kind[6:]
				in.Listen = ln.Addr().String()
				ln.Close()
				in.TLS = nil
			}
			const username = "independent-user"
			switch in.Protocol {
			case "socks", "http", "naive", "mieru":
				in.Users[0].Username = in.Users[0].Password + ".username"
				check(t, os.WriteFile(in.Users[0].Username, []byte(username), 0600))
			}
			s, err := Start(cfg, builtin.Lookup)
			check(t, err)
			defer s.Close()
			dst := echo(t)
			if in.Protocol == "mieru" {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				c, stop, err := testclient.Mieru(ctx, netip.MustParseAddrPort(in.Listen), dst, username, testUUID, in.Transport)
				if stop != nil {
					defer stop()
				}
				check(t, err)
				defer c.Close()
				c.SetDeadline(time.Now().Add(4 * time.Second))
				exchange(t, c, []byte("mieru"))
				return
			}
			raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
			check(t, err)
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(3 * time.Second))
			var c net.Conn = tls.Client(raw, tc)
			switch kind {
			case "vmess":
				c, err = testclient.VMess(c, dst, testUUID)
			case "socks":
				err = testclient.Socks(c, dst, username, testUUID)
			case "trojan":
				err = testclient.Trojan(c, dst, testUUID)
			case "anytls":
				var stop func()
				c, stop, err = testclient.AnyTLS(t.Context(), c, dst, testUUID)
				if stop != nil {
					defer stop()
				}
			case "http", "naive":
				_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nPadding: test\r\n\r\n", dst, dst, base64.StdEncoding.EncodeToString([]byte(username+":"+testUUID)))
				check(t, err)
				r := bufio.NewReader(c)
				resp, e := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
				check(t, e)
				if resp.StatusCode != 200 {
					t.Fatal(resp.StatusCode)
				}
				if kind == "naive" {
					if resp.Header.Get("Padding") == "" {
						t.Fatal("missing Naive padding")
					}
					for i := range 10 {
						var payload = []byte("naive")
						if i < 8 {
							payload = append([]byte{0, 5, 0}, payload...)
						}
						_, err = c.Write(payload)
						check(t, err)
						var header [3]byte
						if i < 8 {
							_, err = io.ReadFull(r, header[:])
							check(t, err)
							if binary.BigEndian.Uint16(header[:]) != 5 {
								t.Fatal(header)
							}
						}
						data := make([]byte, 5+int(header[2]))
						_, err = io.ReadFull(r, data)
						check(t, err)
						if string(data[:5]) != "naive" {
							t.Fatal("frame mismatch")
						}
					}
					return
				}
			}
			check(t, err)
			defer c.Close()
			exchange(t, c, []byte("test"))
		})
	}
}
