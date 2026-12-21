package transport

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Question struct {
	Name        string
	Type, Class uint16
}

type Message struct{ msg *dns.Msg }

func Address(host string, ipv6 bool) *Message {
	typ := uint16(dns.TypeA)
	if ipv6 {
		typ = dns.TypeAAAA
	}
	return &Message{new(dns.Msg).SetQuestion(dns.Fqdn(host), typ)}
}

func (q Question) Request() *Message {
	m := new(dns.Msg).SetQuestion(q.Name, q.Type)
	m.Question[0].Qclass = q.Class
	return &Message{m}
}

func (m *Message) Key() Question {
	v := m.msg.Question[0]
	return Question{strings.ToLower(v.Name), v.Qtype, v.Qclass}
}
func (m *Message) Cacheable() bool {
	q := m.msg
	return len(q.Extra) == 0 && len(q.Ns) == 0 && len(q.Answer) == 0 && q.RecursionDesired && !q.CheckingDisabled && !q.AuthenticatedData
}

func (q Question) TypeName() string { return dns.TypeToString[q.Type] }
func (m *Message) RCode() string    { return dns.RcodeToString[m.msg.Rcode] }
func (m *Message) Answers() int     { return len(m.msg.Answer) }

type Kind uint8

const (
	Invalid Kind = iota
	Incomplete
	NameError
	NoData
	Positive
)

func (m *Message) Positive() bool { return m.Kind() == Positive }

func (m *Message) Kind() Kind {
	k, _, _ := m.inspect(false)
	return k
}

func (m *Message) Aliases() []string {
	_, aliases, _ := m.inspect(false)
	return aliases
}
func (m *Message) Success() bool { return m.msg.Rcode == dns.RcodeSuccess }
func (m *Message) StaleAllowed() bool {
	if !m.Positive() || m.msg.AuthenticatedData || m.msg.Question[0].Qclass != dns.ClassINET {
		return false
	}
	for _, list := range [][]dns.RR{m.msg.Answer, m.msg.Ns, m.msg.Extra} {
		for _, rr := range list {
			switch rr.Header().Rrtype {
			case dns.TypeRRSIG, dns.TypeSIG, dns.TypeTSIG:
				return false
			}
		}
	}
	for _, rr := range m.msg.Answer {
		if rr.Header().Rrtype == m.msg.Question[0].Qtype {
			return true
		}
	}
	return false
}
func (m *Message) Copy() *Message { return &Message{m.msg.Copy()} }

func (m *Message) For(q *Message, age time.Duration, stale bool) *Message {
	out := m.msg.Copy()
	out.Id = q.msg.Id
	out.Question[0] = q.msg.Question[0]
	seconds := uint32(max(0, min(age/time.Second, 1<<32-1)))
	for _, list := range [][]dns.RR{out.Answer, out.Ns, out.Extra} {
		for _, rr := range list {
			h := rr.Header()
			if h.Rrtype != dns.TypeOPT {
				if stale {
					h.Ttl = 0
				} else {
					h.Ttl -= min(h.Ttl, seconds)
				}
			}
		}
	}
	return &Message{out}
}

func (m *Message) Size() int             { return m.msg.Len() }
func (m *Message) Pack() ([]byte, error) { return m.msg.Copy().Pack() }
func Unpack(data []byte) (*Message, error) {
	msg := new(dns.Msg)
	if err := msg.Unpack(data); err != nil {
		return nil, err
	}
	if !valid(msg) {
		return nil, errors.New("invalid cached DNS message")
	}
	return &Message{msg}, nil
}

func valid(m *dns.Msg) bool {
	return m != nil && m.Response && m.Opcode == dns.OpcodeQuery && !m.Truncated && len(m.Question) == 1 && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError)
}

func (a Upstream) Exchange(ctx context.Context, request *Message) (*Message, error) {
	q := request.msg.Copy()
	m, err := a.exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	if !valid(m) || m.Id != q.Id {
		return nil, errors.New("invalid DNS response")
	}
	answer := &Message{m}
	if answer.Key() != request.Key() || answer.Kind() == Invalid {
		return nil, errors.New("mismatched DNS response")
	}
	return answer, nil
}

func (m *Message) Targets(yield func(string, netip.Addr) bool) {
	for _, rr := range m.msg.Answer {
		var ip netip.Addr
		var domain string
		switch v := rr.(type) {
		case *dns.A:
			ip, _ = netip.AddrFromSlice(v.A)
		case *dns.AAAA:
			ip, _ = netip.AddrFromSlice(v.AAAA)
		case *dns.CNAME:
			domain = v.Target
		default:
			continue
		}
		if !yield(domain, ip.Unmap()) {
			return
		}
	}
}

func (a *Message) TTL(negativeTTL time.Duration) time.Duration {
	m := a.msg
	ttl := ^uint32(0)
	switch a.Kind() {
	case Invalid, Incomplete:
		return 0
	case NameError, NoData:
		ttl = 0
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				ttl = min(soa.Minttl, soa.Hdr.Ttl, uint32(min(negativeTTL/time.Second, 86400)))
			}
		}
	}
	for _, list := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range list {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl = min(ttl, rr.Header().Ttl)
			}
		}
	}
	if ttl == 0 || ttl > 1<<31-1 {
		return 0
	}
	return time.Duration(ttl) * time.Second
}

func (a *Message) IPs(host string, ipv6 bool) []netip.Addr {
	q := a.msg.Question[0]
	if !strings.EqualFold(dns.Fqdn(host), q.Name) || q.Qclass != dns.ClassINET || ipv6 && q.Qtype != dns.TypeAAAA || !ipv6 && q.Qtype != dns.TypeA {
		return nil
	}
	_, _, ips := a.inspect(true)
	return ips
}

func (a *Message) inspect(addresses bool) (Kind, []string, []netip.Addr) {
	m := a.msg
	q := m.Question[0]
	name := strings.ToLower(q.Name)
	var aliases []string
	var ips []netip.Addr
	for {
		next := ""
		found := false
		for _, rr := range m.Answer {
			h := rr.Header()
			if !strings.EqualFold(name, h.Name) || q.Qclass != dns.ClassANY && h.Class != q.Qclass {
				continue
			}
			if h.Rrtype != q.Qtype && q.Qtype != dns.TypeANY {
				if v, ok := rr.(*dns.CNAME); ok {
					next = strings.ToLower(v.Target)
				}
				continue
			}
			var ip netip.Addr
			switch v := rr.(type) {
			case *dns.A:
				ip, _ = netip.AddrFromSlice(v.A)
				if !ip.Unmap().Is4() {
					continue
				}
			case *dns.AAAA:
				ip, _ = netip.AddrFromSlice(v.AAAA)
				if !ip.Is6() {
					continue
				}
			}
			found = true
			if addresses && ip.IsValid() && !slices.Contains(ips, ip.Unmap()) {
				ips = append(ips, ip.Unmap())
			}
		}
		if found && m.Rcode == dns.RcodeSuccess {
			return Positive, aliases, ips
		}
		if next == "" {
			break
		}
		if len(aliases) >= 16 || strings.EqualFold(next, q.Name) || slices.Contains(aliases, next) {
			return Invalid, nil, nil
		}
		aliases = append(aliases, next)
		name = next
	}
	if m.Rcode == dns.RcodeNameError {
		return NameError, aliases, nil
	}
	for _, rr := range m.Ns {
		if _, ok := rr.(*dns.SOA); ok {
			return NoData, aliases, nil
		}
	}
	if len(aliases) > 0 {
		return Incomplete, aliases, nil
	}
	return NoData, nil, nil
}
