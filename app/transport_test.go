package app

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"mio/protocol/builtin"
	"mio/protocol/testclient"
)

func TestVLESSTransport(t *testing.T) {
	for _, kind := range []string{"vision", "httpupgrade", "smux", "yamux", "h2mux", "uot"} {
		t.Run(kind, func(t *testing.T) {
			cfg, tc := fixture(t, "vless")
			in := &cfg.Inbounds[0]
			switch kind {
			case "vision":
				in.Flow = "xtls-rprx-vision"
			case "httpupgrade":
				in.Transport = kind
				in.Path = "/mio"
			case "uot":
			default:
				in.Mux.Enabled = true
				in.Mux.Padding = true
				in.Mux.Protocol = kind
			}
			s, err := Start(cfg, builtin.Lookup)
			check(t, err)
			defer s.Close()
			raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
			check(t, err)
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(4 * time.Second))
			tlsConn := tls.Client(raw, tc)
			check(t, tlsConn.Handshake())
			if kind == "httpupgrade" {
				_, err = fmt.Fprint(tlsConn, "GET /mio HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				check(t, err)
				resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
				check(t, err)
				if resp.StatusCode != 101 {
					t.Fatal(resp.StatusCode)
				}
			}
			var c net.Conn
			switch kind {
			case "uot":
				c, err = testclient.UOT(t.Context(), tlsConn, udpEcho(t), testUUID)
			case "vision", "httpupgrade":
				c, err = testclient.Dial(tlsConn, echo(t), "vless", testUUID, in.Flow)
			default:
				var stop func()
				c, stop, err = testclient.Mux(t.Context(), tlsConn, echo(t), testUUID, kind)
				if stop != nil {
					defer stop()
				}
			}
			check(t, err)
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			exchange(t, c, []byte("hello"))
		})
	}
}
