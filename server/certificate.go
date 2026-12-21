package server

import (
	"crypto/tls"
	"log/slog"
	"maps"
	"time"

	mtls "mio/common/tls"
	logging "mio/log"
	"mio/option"
)

func (n *node) loadCertificate(opt *option.TLS, old *node) error {
	var pair tls.Certificate
	var err error
	if len(opt.Cert) != 0 || len(opt.Key) != 0 {
		pair, err = mtls.ParseCertificate(opt.Cert, opt.Key)
	} else {
		n.files = mtls.CertificateFiles{Cert: opt.CertFile, Key: opt.KeyFile}
		if old != nil && old.tls != nil && old.files == n.files && n.files.Cert != "" {
			pair, n.certDigest = old.tls.Certificates[0], old.certDigest
		} else {
			pair, n.certDigest, err = n.files.Load(mtls.CertificateDigest{})
		}
	}
	if err != nil {
		return err
	}
	n.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	keys, err := mtls.ECHKeys(opt)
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
	failures := make(map[mtls.CertificateFiles]string)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		sources := make(map[mtls.CertificateFiles]mtls.CertificateDigest)
		for _, n := range s.current.Load().nodes {
			if n.files.Cert == "" {
				continue
			}
			if digest, ok := sources[n.files]; ok && digest != n.certDigest {
				sources[n.files] = mtls.CertificateDigest{}
			} else {
				sources[n.files] = n.certDigest
			}
		}
		for files, previous := range sources {
			if s.ctx.Err() != nil {
				return
			}
			pair, digest, err := files.Load(previous)
			if err != nil {
				if failures[files] != err.Error() {
					slog.Warn("certificate.reload_failed", "certificate", files.Cert, "reason", logging.Reason(err))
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

func (s *Server) replaceCertificate(files mtls.CertificateFiles, pair tls.Certificate, digest mtls.CertificateDigest) {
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
