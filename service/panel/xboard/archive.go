package xboard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"mio/common/kv"
	"mio/option"
)

var archiveBucket = []byte("panel-snapshot-v1")

type Archive struct {
	pins, receipts *protocolPins
	db             *kv.DB
	aead           cipher.AEAD
	key            [32]byte
	aad            [32]byte
	previous       [][32]byte
	token          [32]byte
	integrity      []byte
	tracked        bool
	index          [32]byte
	versions       map[int64]stamp
}

type Saved struct {
	Snapshot *Snapshot
	Updated  time.Time
}

func (c *Client) Archive(db *kv.DB) (*Archive, error) {
	if err := c.pins.init(db, c.prefix); err != nil {
		return nil, err
	}
	if c.Panel.Version == 2 {
		if err := c.receipts.init(db, "receipts:"+c.prefix); err != nil {
			return nil, err
		}
	}
	enabled := Enabled(c.Panel.Snapshot.Enabled)
	if !enabled && db != nil {
		a := &Archive{db: db, key: sha256.Sum256([]byte(c.prefix))}
		if err := a.Save(nil); err != nil {
			return nil, err
		}
	}
	if !enabled && c.Panel.Snapshot.Key == "" {
		return nil, nil
	}
	token, err := c.token()
	if err != nil {
		return nil, err
	}
	archive, err := c.newArchive(db, token)
	if err != nil {
		return nil, err
	}
	if c.Panel.Snapshot.Key != "" {
		vault := *archive
		c.vault = &vault
	}
	if !enabled {
		return nil, nil
	}
	return archive, nil
}

func (c *Client) RefreshArchive(a *Archive) (*Archive, error) {
	if a == nil {
		return nil, nil
	}
	token, err := c.token()
	if err != nil {
		return nil, err
	}
	if sha256.Sum256([]byte(token)) == a.token {
		return a, nil
	}
	c.machineTag = ""
	return c.newArchive(a.db, token)
}

func (c *Client) newArchive(db *kv.DB, token string) (*Archive, error) {
	var err error
	var key []byte
	if c.Panel.Snapshot.Key == "" {
		key, err = hkdf.Key(sha256.New, []byte(token), []byte(c.prefix), "Mio XBoard offline snapshot v1", 32)
		if err != nil {
			return nil, err
		}
	} else {
		data, err := option.ReadFile(c.Panel.Snapshot.Key, 4096)
		if err != nil {
			return nil, err
		}
		key, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(key) != 32 {
			return nil, errors.New("snapshot encryption key must be 32 bytes in Base64")
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	integrity, err := hkdf.Key(sha256.New, key, []byte(c.prefix), "Mio XBoard user integrity v2", 32)
	if err != nil {
		return nil, err
	}
	a := &Archive{pins: &c.pins, receipts: &c.receipts, integrity: integrity, tracked: c.Panel.MaxStale > 0, db: db, aead: aead, key: sha256.Sum256([]byte(c.prefix)), token: sha256.Sum256([]byte(token))}
	policies := []option.Panel{c.Panel}
	for _, mode := range []string{"poll", "auto", "notify", "delta"} {
		p := c.Panel
		p.LegacySync = mode
		policies = append(policies, p)
	}
	if c.Panel.Retry.Jitter == 0.2 {
		for _, p := range policies {
			p.Retry.Jitter = 0
			policies = append(policies, p)
		}
	}
	for i, p := range policies {
		policy, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(append(policy, token...))
		if i == 0 {
			a.aad = sum
		} else {
			a.previous = append(a.previous, sum)
		}
	}
	return a, nil
}
