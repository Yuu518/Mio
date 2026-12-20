package app

import (
	"crypto/sha256"
	"crypto/tls"
	"log/slog"
	"maps"
	"time"

	"mio/config"
	"mio/logging"
)

type certificateFiles struct {
	cert, key string
}

type certificateDigest [2][32]byte

func (f certificateFiles) load(previous certificateDigest) (tls.Certificate, certificateDigest, error) {
	cert, err := config.ReadFile(f.cert, 1<<20)
	if err != nil {
		return tls.Certificate{}, previous, err
	}
	key, err := config.ReadFile(f.key, 1<<20)
	if err != nil {
		return tls.Certificate{}, previous, err
	}
	digest := certificateDigest{sha256.Sum256(cert), sha256.Sum256(key)}
	if digest == previous {
		return tls.Certificate{}, previous, nil
	}
	pair, err := parseCertificate(cert, key)
	return pair, digest, err
}

func parseCertificate(cert, key []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, logging.NewError("invalid_key_pair", err.Error())
	}
	now := time.Now()
	if pair.Leaf == nil || now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return tls.Certificate{}, logging.NewError("invalid_certificate_time", "certificate outside validity period")
	}
	return pair, nil
}

func (n *node) loadCertificate(opt *config.TLS, old *node) error {
	var pair tls.Certificate
	var err error
	if len(opt.Cert) != 0 || len(opt.Key) != 0 {
		pair, err = parseCertificate(opt.Cert, opt.Key)
	} else {
		n.files = certificateFiles{opt.CertFile, opt.KeyFile}
		if old != nil && old.tls != nil && old.files == n.files && n.files.cert != "" {
			pair, n.certDigest = old.tls.Certificates[0], old.certDigest
		} else {
			pair, n.certDigest, err = n.files.load(certificateDigest{})
		}
	}
	if err != nil {
		return err
	}
	n.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	keys, err := echKeys(opt)
	if err != nil {
		return err
	}
	if len(keys) > 0 {
		n.tls.MinVersion = tls.VersionTLS13
		n.tls.EncryptedClientHelloKeys = keys
	}
	return nil
}

func (s *Server) watchCertificates() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	failures := make(map[certificateFiles]string)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		sources := make(map[certificateFiles]certificateDigest)
		for _, n := range s.current.Load().nodes {
			if n.files.cert == "" {
				continue
			}
			if digest, ok := sources[n.files]; ok && digest != n.certDigest {
				sources[n.files] = certificateDigest{}
			} else {
				sources[n.files] = n.certDigest
			}
		}
		for files, previous := range sources {
			if s.ctx.Err() != nil {
				return
			}
			pair, digest, err := files.load(previous)
			if err != nil {
				if failures[files] != err.Error() {
					slog.Warn("certificate.reload_failed", "certificate", files.cert, "reason", logging.Reason(err))
					failures[files] = err.Error()
				}
				continue
			}
			delete(failures, files)
			if digest != previous {
				s.replaceCertificate(files, pair, digest)
			}
		}
	}
}

func (s *Server) replaceCertificate(files certificateFiles, pair tls.Certificate, digest certificateDigest) {
	s.control.Lock()
	defer s.control.Unlock()
	if s.closed {
		return
	}
	current := s.current.Load()
	next := *current
	next.nodes = maps.Clone(current.nodes)
	for addr, n := range current.nodes {
		if n.files != files || n.certDigest == digest {
			continue
		}
		updated := *n
		updated.tls = n.tls.Clone()
		updated.tls.Certificates = []tls.Certificate{pair}
		updated.certDigest = digest
		next.nodes[addr] = &updated
		slog.Info("certificate.reloaded", "inbound", n.display)
	}
	s.current.Store(&next)
}
