package option

import "time"

type QUIC struct {
	Streams      int64         `yaml:"max-streams"`
	Idle         time.Duration `yaml:"max-idle-timeout"`
	StreamWindow Size          `yaml:"max-stream-receive-window"`
	ConnWindow   Size          `yaml:"max-connection-receive-window"`
}
