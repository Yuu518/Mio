package tls

import (
	"crypto/sha256"
	"crypto/tls"
	"time"

	logging "mio/log"
	"mio/option"
)

type CertificateFiles struct {
	Cert, Key string
}

type CertificateDigest [2][32]byte

func (f CertificateFiles) Load(previous CertificateDigest) (tls.Certificate, CertificateDigest, error) {
	cert, err := option.ReadFile(f.Cert, 1<<20)
	if err != nil {
		return tls.Certificate{}, previous, err
	}
	key, err := option.ReadFile(f.Key, 1<<20)
	if err != nil {
		return tls.Certificate{}, previous, err
	}
	digest := CertificateDigest{sha256.Sum256(cert), sha256.Sum256(key)}
	if digest == previous {
		return tls.Certificate{}, previous, nil
	}
	pair, err := ParseCertificate(cert, key)
	return pair, digest, err
}

func ParseCertificate(cert, key []byte) (tls.Certificate, error) {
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
