package option

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"mio/common/yaml"
)

type User struct {
	Name           string      `yaml:"-" json:"-"`
	Inline         userSecrets `yaml:",inline" json:"-"`
	UserKey        string      `yaml:"userkey-file"`
	Username       string      `yaml:"username-file"`
	Password       string      `yaml:"password-file"`
	MaxUDP         int         `yaml:"-"`
	ID             int64       `yaml:"-"`
	UUID           string      `yaml:"uuid-file"`
	PSK            string      `yaml:"psk-file"`
	Key            string      `yaml:"key-file"`
	MaxConnections int         `yaml:"-"`
	Rate           userRate    `yaml:"-"`
}

type UserRef struct {
	Name string
	ID   int64
}

func validUserName(name string) bool {
	return len(name) <= 255 && utf8.ValidString(name) && strings.TrimSpace(name) != "" && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (u *UserRef) UnmarshalYAML(n *yaml.Node) error {
	switch n.ShortTag() {
	case "!!str":
		if validUserName(n.Value) {
			*u = UserRef{Name: n.Value}
			return nil
		}
	case "!!int":
		var id int64
		if n.Decode(&id) == nil && id > 0 {
			*u = UserRef{ID: id}
			return nil
		}
	}
	return errors.New("expected a local user name or positive panel user ID")
}

func (u UserRef) String() string {
	if u.Name != "" {
		return u.Name
	}
	return strconv.FormatInt(u.ID, 10)
}

func (u *User) SetLocalName(name string) error {
	if !validUserName(name) {
		return errors.New("expected a nonblank user name of at most 255 bytes without control characters")
	}
	u.Name, u.ID = name, 1
	if name != "default" {
		sum := sha256.Sum256([]byte(name))
		u.ID = int64(binary.BigEndian.Uint64(sum[:8])%(math.MaxInt64-1)) + 2
	}
	return nil
}

func (u User) Ref() UserRef {
	if u.Name != "" {
		return UserRef{Name: u.Name}
	}
	return UserRef{ID: u.ID}
}
