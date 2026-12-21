package identifier

import (
	"errors"
	"github.com/gofrs/uuid/v5"
)

func Normalize(value string) (string, error) {
	id, err := uuid.FromString(value)
	if err != nil || id == uuid.Nil {
		return "", errors.New("invalid UUID")
	}
	return id.String(), nil
}

func New() (string, error) {
	id, err := uuid.NewV4()
	if err != nil {
		return "", err
	}
	return id.String(), nil
}
