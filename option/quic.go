package option

import "time"

type QUIC struct {
	Streams      int64         `yaml:"-"`
	Idle         time.Duration `yaml:"-"`
	StreamWindow Size          `yaml:"max-stream-receive-window"`
	ConnWindow   Size          `yaml:"max-connection-receive-window"`
}
