package http2

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

type streamKey struct{}

func Authenticated(ctx context.Context) {
	if s, ok := ctx.Value(streamKey{}).(*Stream); ok {
		s.SetDeadline(time.Time{})
	}
}

type Stream struct {
	net.Conn
	body   io.ReadCloser
	writer http.ResponseWriter
	ctl    *http.ResponseController
}

func New(conn net.Conn, req *http.Request, w http.ResponseWriter) *Stream {
	return &Stream{conn, req.Body, w, http.NewResponseController(w)}
}

func (s *Stream) Read(b []byte) (int, error) { return s.body.Read(b) }
func (s *Stream) Write(b []byte) (int, error) {
	n, err := s.writer.Write(b)
	if err == nil {
		err = s.ctl.Flush()
	}
	return n, err
}
func (s *Stream) Close() error                       { return s.body.Close() }
func (s *Stream) SetReadDeadline(t time.Time) error  { return s.ctl.SetReadDeadline(t) }
func (s *Stream) SetWriteDeadline(t time.Time) error { return s.ctl.SetWriteDeadline(t) }
func (s *Stream) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

type Options struct {
	Path, Service   string
	Hosts           []string
	Handshake, Idle time.Duration
}

func ServeConn(ctx context.Context, conn net.Conn, idle time.Duration, handler http.HandlerFunc) {
	server := http2.Server{MaxConcurrentStreams: 128, IdleTimeout: idle}
	server.ServeConn(conn, &http2.ServeConnOpts{Context: ctx, BaseConfig: &http.Server{MaxHeaderBytes: 16384}, Handler: handler})
}

func (o Options) Serve(ctx context.Context, conn net.Conn, handle func(context.Context, net.Conn) error) {
	ServeConn(ctx, conn, o.Idle, func(w http.ResponseWriter, req *http.Request) {
		grpc := o.Service != ""
		path := o.Path
		if path == "" {
			path = "/"
		}
		if grpc {
			path = "/" + o.Service + "/Tun"
		}
		if req.URL.Path != path || len(o.Hosts) > 0 && !slices.ContainsFunc(o.Hosts, func(host string) bool { return strings.EqualFold(req.Host, host) }) || grpc && (req.Method != "POST" || !strings.HasPrefix(req.Header.Get("Content-Type"), "application/grpc")) {
			http.NotFound(w, req)
			return
		}
		if grpc {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
		}
		s := New(conn, req, w)
		defer s.Close()
		w.WriteHeader(http.StatusOK)
		if s.ctl.Flush() != nil {
			return
		}
		s.SetDeadline(time.Now().Add(o.Handshake))
		var c net.Conn = s
		if grpc {
			c = &gun{Conn: s, input: bufio.NewReader(s)}
		}
		if err := handle(context.WithValue(req.Context(), streamKey{}, s), c); grpc {
			if err == nil {
				w.Header().Set("Grpc-Status", "0")
			} else {
				w.Header().Set("Grpc-Status", "13")
			}
		}
	})
}

type gun struct {
	net.Conn
	input *bufio.Reader
	left  int
}

func (g *gun) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for g.left == 0 {
		var head [5]byte
		if _, err := io.ReadFull(g.input, head[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(head[1:])
		if head[0] != 0 || size > 4<<20 {
			return 0, errors.New("invalid gRPC message")
		}
		if size == 0 {
			continue
		}
		field, err := g.input.ReadByte()
		if err != nil || field != 10 {
			return 0, errors.New("invalid gRPC field")
		}
		n, err := binary.ReadUvarint(g.input)
		if err != nil || n > uint64(size) || n+1+uint64(len(binary.AppendUvarint(nil, n))) != uint64(size) {
			return 0, errors.New("invalid gRPC payload size")
		}
		g.left = int(n)
	}
	n, err := g.input.Read(p[:min(g.left, len(p))])
	g.left -= n
	return n, err
}

func (g *gun) Write(p []byte) (int, error) {
	head := make([]byte, 6, 16)
	head[5] = 10
	head = binary.AppendUvarint(head, uint64(len(p)))
	binary.BigEndian.PutUint32(head[1:], uint32(len(head)-5+len(p)))
	n, err := g.Conn.Write(append(head, p...))
	return max(0, n-len(head)), err
}
