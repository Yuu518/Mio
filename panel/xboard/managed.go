package xboard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mio/adapter/acme"
	"mio/adapter/kv"
	"mio/config"
)

var certBucket = []byte("panel-identity-v1")
var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func (a *Archive) identity(name string, value []byte) ([]byte, error) {
	id := sha256.Sum256(append(a.key[:], name...))
	if value != nil {
		sealed := a.aead.Seal(nil, nil, value, id[:])
		return nil, a.db.Update(func(tx *kv.Tx) error {
			b, err := tx.Ensure(certBucket)
			if err != nil {
				return err
			}
			return b.Put(id[:], sealed)
		})
	}
	var out []byte
	err := a.db.View(func(tx *kv.Tx) error {
		if b := tx.Bucket(certBucket); b != nil {
			if raw := b.Get(id[:]); raw != nil {
				var err error
				out, err = a.aead.Open(nil, nil, raw, id[:])
				return err
			}
		}
		return nil
	})
	return out, err
}

func (c *Client) accountKey() (*ecdsa.PrivateKey, error) {
	raw, err := c.vault.identity("acme", nil)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		return x509.ParseECPrivateKey(raw)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err = x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	_, err = c.vault.identity("acme", raw)
	return key, err
}

func (c *Client) issue(ctx context.Context, opt acme.Options, mode string) (*config.TLS, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := &config.TLS{Key: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})}
	if mode == "self" {
		now := time.Now()
		template := &x509.Certificate{DNSNames: []string{opt.Domain}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		out.Cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	} else {
		account, err := c.accountKey()
		if err != nil {
			return nil, err
		}
		if mode == "dns" {
			token, err := config.ReadFile(c.Panel.TLS.DNSToken, 4096)
			if err != nil {
				return nil, err
			}
			opt.Token = strings.TrimSpace(string(token))
			if opt.Token == "" {
				return nil, errors.New("empty DNS token")
			}
		}
		out.Cert, err = acme.Issue(ctx, opt, account, key)
		if err != nil {
			return nil, err
		}
	}
	pair, err := tls.X509KeyPair(out.Cert, out.Key)
	if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(opt.Domain) != nil || time.Now().Before(pair.Leaf.NotBefore) || !time.Now().Before(pair.Leaf.NotAfter) {
		return nil, errors.New("invalid issued certificate")
	}
	out.RenewAt = pair.Leaf.NotAfter.Add(-pair.Leaf.NotAfter.Sub(pair.Leaf.NotBefore) / 3)
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	_, err = c.vault.identity(mode+":"+opt.Domain, data)
	return out, err
}

func (c *Client) managedCertificate(ctx context.Context, n nodeConfig, domain, mode string) (*config.TLS, error) {
	local := c.Panel.TLS
	if c.vault == nil || c.vault.db == nil || len(domain) > 253 || !slices.Contains(local.Domains, domain) {
		return nil, errors.New("managed TLS requires allowed-domains and snapshot.encryption-key-file")
	}
	for label := range strings.SplitSeq(domain, ".") {
		if !dnsLabel.MatchString(label) {
			return nil, errors.New("invalid certificate domain")
		}
	}
	opt := acme.Options{Domain: domain}
	if mode != "self" {
		if !local.Agree {
			return nil, errors.New("ACME terms not accepted")
		}
		opt.Email, _ = n.Cert["email"].(string)
		if opt.Email != "" {
			addr, err := mail.ParseAddress(opt.Email)
			if err != nil || addr.Address != opt.Email {
				return nil, errors.New("invalid ACME email")
			}
		}
		if mode == "http" {
			opt.Port = local.HTTPPort
			if opt.Port == 0 || n.Cert["http_port"] != nil && fmt.Sprint(n.Cert["http_port"]) != strconv.Itoa(int(opt.Port)) {
				return nil, errors.New("unauthorized HTTP challenge port")
			}
		} else {
			opt.Zone = local.DNSZone
			if n.Cert["dns_provider"] != "cloudflare" || local.DNSToken == "" || opt.Zone == "" || domain != opt.Zone && !strings.HasSuffix(domain, "."+opt.Zone) {
				return nil, errors.New("unauthorized DNS provider or zone")
			}
		}
	}
	name := mode + ":" + domain
	raw, err := c.vault.identity(name, nil)
	if err != nil {
		return nil, err
	}
	var valid *config.TLS
	if raw != nil {
		var stored config.TLS
		if err = json.Unmarshal(raw, &stored); err != nil {
			return nil, err
		}
		pair, err := tls.X509KeyPair(stored.Cert, stored.Key)
		if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(domain) != nil {
			return nil, errors.New("invalid stored certificate")
		}
		now := time.Now()
		if now.Before(pair.Leaf.NotAfter) && !now.Before(pair.Leaf.NotBefore) {
			if now.Before(stored.RenewAt) {
				return &stored, nil
			}
			valid = &stored
		}
	}
	if mode == "self" {
		return c.issue(ctx, opt, mode)
	}
	if time.Now().After(c.retryAfter[name]) && c.issuing.CompareAndSwap(false, true) {
		if c.retryAfter == nil {
			c.retryAfter = map[string]time.Time{}
		}
		c.retryAfter[name] = time.Now().Add(30 * time.Minute)
		c.issuance.Go(func() {
			defer c.issuing.Store(false)
			task, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			if _, err := c.issue(task, opt, mode); err != nil && ctx.Err() == nil {
				slog.Warn("ACME issuance failed", "panel", c.Panel.Name, "domain", domain, "mode", mode)
			}
		})
	}
	if valid != nil {
		return valid, nil
	}
	return nil, errors.New("waiting for managed certificate")
}
