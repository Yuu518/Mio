package xboard

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"time"

	"mio/option"
)

func (c *Client) certificate(ctx context.Context, n nodeConfig) (*option.TLS, error) {
	opt := c.Panel.TLS
	mode, _ := n.Cert["cert_mode"].(string)
	if mode == "" {
		mode, _ = n.Cert["mode"].(string)
	}
	if mode == "" || mode == "none" {
		return opt, nil
	}
	if opt == nil {
		return nil, errors.New("panel TLS settings required")
	}
	if mode == "file" && (len(opt.Allowed) == 0 || slices.Contains(opt.Allowed, mode)) {
		return opt, nil
	}
	if !slices.Contains(opt.Allowed, mode) {
		return nil, errors.New("unapproved certificate mode")
	}
	domain, _ := n.Cert["domain"].(string)
	if domain == "" {
		domain = n.ServerName
	}
	if domain == "" {
		domain = n.Host
	}
	if len(opt.Domains) > 0 && !slices.Contains(opt.Domains, domain) {
		return nil, errors.New("unapproved TLS domain")
	}
	if mode == "self" || mode == "http" || mode == "dns" {
		return c.managedCertificate(ctx, n, domain, mode)
	}
	if mode != "content" {
		return nil, errors.New("unsupported certificate mode")
	}
	cert, _ := n.Cert["cert_content"].(string)
	key, _ := n.Cert["key_content"].(string)
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil || pair.Leaf == nil || time.Now().Before(pair.Leaf.NotBefore) || time.Now().After(pair.Leaf.NotAfter) || domain != "" && pair.Leaf.VerifyHostname(domain) != nil {
		return nil, errors.New("invalid panel certificate")
	}
	return &option.TLS{Cert: []byte(cert), Key: []byte(key)}, nil
}
