package xboard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var errTokenRequired = errors.New("XBoard token parameter required")

type tokenAuth struct {
	identity [32]byte
	checked  time.Time
	query    bool
}

func (c *Client) authentication(token string) *tokenAuth {
	auth := c.auth.Load()
	if auth != nil && auth.identity == sha256.Sum256([]byte(token)) {
		return auth
	}
	return nil
}

func missingToken(raw []byte) bool {
	var failure struct {
		Message string              `json:"message"`
		Errors  map[string][]string `json:"errors"`
	}
	if json.Unmarshal(raw, &failure) != nil {
		return false
	}
	message := failure.Message
	if len(failure.Errors) > 0 {
		fields := failure.Errors["token"]
		if len(failure.Errors) != 1 || len(fields) != 1 {
			return false
		}
		message = fields[0]
		if message == "validation.required" {
			return true
		}
	}
	message = strings.ToLower(strings.Trim(strings.TrimSpace(message), ".。"))
	switch message {
	case "the token field is required", "token is required", "token field is required", "missing token", "token required":
		return true
	}
	switch strings.ReplaceAll(message, " ", "") {
	case "token不能为空", "token字段不能为空", "token为必填项", "token字段为必填项", "必须填写token", "token字段是必须的", "token是必填项", "token字段是必需的", "token是必须的", "token字段必须填写", "token必须填写", "token为必填字段", "缺少token参数":
		return true
	}
	return false
}
