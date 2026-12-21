package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/libdns/cloudflare"
	"github.com/libdns/libdns"
	"golang.org/x/crypto/acme"
)

type Options struct {
	Domain, Email, Zone, Token string
	Port                       uint16
}

func Issue(ctx context.Context, opt Options, account, key *ecdsa.PrivateKey) ([]byte, error) {
	client := &acme.Client{Key: account}
	reg := &acme.Account{}
	if opt.Email != "" {
		reg.Contact = []string{"mailto:" + opt.Email}
	}
	if _, err := client.Register(ctx, reg, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(opt.Domain))
	if err != nil {
		return nil, err
	}
	for _, url := range order.AuthzURLs {
		auth, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return nil, err
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		kind := "http-01"
		if opt.Port == 0 {
			kind = "dns-01"
		}
		i := slices.IndexFunc(auth.Challenges, func(ch *acme.Challenge) bool { return ch.Type == kind })
		if i < 0 {
			return nil, errors.New("ACME challenge unavailable")
		}
		if err = authorize(ctx, client, opt, auth.Challenges[i], url); err != nil {
			return nil, err
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, err
	}
	req, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{opt.Domain}}, key)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, req, true)
	if err != nil {
		return nil, err
	}
	var cert []byte
	for _, der := range chain {
		cert = append(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return cert, nil
}

func authorize(ctx context.Context, c *acme.Client, opt Options, ch *acme.Challenge, url string) (err error) {
	if opt.Port != 0 {
		response, err := c.HTTP01ChallengeResponse(ch.Token)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(int(opt.Port)))
		if err != nil {
			return err
		}
		srv := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != c.HTTP01ChallengePath(ch.Token) {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(response))
		})}
		defer srv.Close()
		go srv.Serve(ln)
	} else {
		value, err := c.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return err
		}
		provider := &cloudflare.Provider{APIToken: opt.Token}
		domain := "_acme-challenge." + opt.Domain + "."
		zone := opt.Zone + "."
		records, err := provider.AppendRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: libdns.RelativeName(domain, zone), TTL: time.Minute, Text: value}})
		if err != nil {
			return err
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, e := provider.DeleteRecords(cleanup, zone, records)
			err = errors.Join(err, e)
		}()
		for {
			answers, _ := net.DefaultResolver.LookupTXT(ctx, domain)
			if slices.Contains(answers, value) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
		}
	}
	if _, err = c.Accept(ctx, ch); err != nil {
		return err
	}
	_, err = c.WaitAuthorization(ctx, url)
	return err
}
