package testdns

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	A        = dns.TypeA
	AAAA     = dns.TypeAAAA
	TXT      = dns.TypeTXT
	HTTPS    = dns.TypeHTTPS
	Success  = dns.RcodeSuccess
	NXDomain = dns.RcodeNameError
	Failure  = dns.RcodeServerFailure
)

type Reply struct {
	Code    int
	TTL     uint32
	Address string
	Alias   string
}

func Serve(t testing.TB, reply func(name string, typ uint16) Reply) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	s := dns.Server{PacketConn: conn, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		item := q.Question[0]
		r := reply(item.Name, item.Qtype)
		m := new(dns.Msg).SetRcode(q, r.Code)
		hdr := dns.RR_Header{Name: item.Name, Rrtype: item.Qtype, Class: dns.ClassINET, Ttl: r.TTL}
		if r.Address != "" {
			if item.Qtype == AAAA {
				m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(r.Address)}}
			} else {
				m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP(r.Address)}}
			}
		} else if r.TTL > 0 {
			hdr.Rrtype = dns.TypeSOA
			m.Ns = []dns.RR{&dns.SOA{Hdr: hdr, Ns: "ns.example.", Mbox: "admin.example.", Minttl: r.TTL}}
		}
		if r.Alias != "" {
			hdr.Rrtype = dns.TypeCNAME
			hdr.Ttl = 60
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: hdr, Target: dns.Fqdn(r.Alias)})
		}
		w.WriteMsg(m)
	})}
	go func() {
		if err := s.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	<-ready
	t.Cleanup(func() { s.Shutdown() })
	return "udp://" + conn.LocalAddr().String()
}

func Query(addr net.Addr, host string, typ uint16) (int, error) {
	c := dns.Client{Net: addr.Network(), Timeout: time.Second}
	ans, _, err := c.Exchange(new(dns.Msg).SetQuestion(dns.Fqdn(host), typ), addr.String())
	if err != nil {
		return 0, err
	}
	return ans.Rcode, nil
}
