package xboard

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"

	"mio/adapter/identifier"
	"mio/config"
	"mio/protocol"
)

type wireRevision int64

func (r *wireRevision) UnmarshalJSON(raw []byte) error {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if *r != 0 || err != nil || n < 1 {
		return errors.New("invalid credential revision")
	}
	*r = wireRevision(n)
	return nil
}

type wireString string

func (s *wireString) UnmarshalJSON(raw []byte) error {
	var value string
	if *s != "" || json.Unmarshal(raw, &value) != nil || value == "" {
		return errors.New("invalid credential field")
	}
	*s = wireString(value)
	return nil
}

type userBatch struct {
	Protocol wireString `json:"credential_protocol"`
	Action   string     `json:"action"`
	Users    []wireUser `json:"users"`
}

type wireUser struct {
	ID         int64        `json:"id"`
	UUID       wireString   `json:"uuid"`
	Revision   wireRevision `json:"revision"`
	Credential credential   `json:"credential"`
	Speed      int64        `json:"speed_limit"`
	Devices    int          `json:"device_limit"`
}

func (u wireUser) account() account {
	return account{ID: u.ID, Speed: u.Speed, Devices: u.Devices, Revision: int64(u.Revision), Credential: u.Credential}
}

func (b *userBatch) prepare(in *config.Inbound, remove bool) error {
	legacy := b.Protocol == ""
	if !legacy && string(b.Protocol) != credentialProtocol(in) {
		return errors.New("unexpected credential protocol")
	}
	for i := range b.Users {
		u := &b.Users[i]
		if legacy {
			if u.Revision != 0 || u.Credential != (credential{}) || remove && u.UUID != "" {
				return errors.New("mixed XBoard credentials")
			}
			if !remove {
				value, err := legacyCredential(in, string(u.UUID))
				if err != nil {
					return err
				}
				u.Credential = value
				u.Revision = 1
			}
		} else if u.UUID != "" || u.Revision < 1 || (u.Credential == (credential{})) != remove {
			return errors.New("invalid versioned XBoard user")
		}
	}
	return nil
}

func legacyCredential(in *config.Inbound, uuid string) (credential, error) {
	if _, err := identifier.Normalize(uuid); err != nil {
		return credential{}, errors.New("invalid panel user UUID")
	}
	switch in.Protocol {
	case "vmess", "vless":
		return credential{UUID: uuid}, nil
	case "tuic":
		return credential{UUID: uuid, Password: uuid}, nil
	case "http", "socks", "naive", "mieru":
		return credential{Username: uuid, Password: uuid}, nil
	case "snell":
		return credential{PSK: uuid}, nil
	case "shadowsocks":
		if _, n := protocol.SS2022Method(in.Method); n != 0 {
			if len(uuid) < n {
				return credential{}, errors.New("short SS2022 user UUID")
			}
			return credential{Key: base64.StdEncoding.EncodeToString([]byte(uuid[:n]))}, nil
		}
		return credential{Password: uuid}, nil
	case "trojan", "hysteria2", "anytls":
		return credential{Password: uuid}, nil
	default:
		return credential{}, errors.New("unsupported legacy credential protocol")
	}
}
