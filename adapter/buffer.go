package adapter

import "net"

type Buffer interface {
	Bytes() []byte
	Release()
}
type DatagramBuffer = Buffer
type FramedConn interface {
	net.Conn
	StreamReader
	InitialPayload() []byte
	DiscardInitialPayload(int)
}
type StreamReader interface {
	ReadChunk() (Buffer, error)
}
type BufferedStreamReader interface {
	StreamReader
	TryReadChunk() (Buffer, error)
}
type TCPReader interface {
	ReadTCPConn() *net.TCPConn
}
type TCPWriter interface {
	WriteTCPConn() *net.TCPConn
}
type StreamWriter interface {
	PrepareWrite([]byte) ([]byte, func([]byte) (int, error))
}
type BufferedStreamWriter interface {
	StreamWriter
	WriteBuffer(int) Buffer
}
type DatagramReader interface {
	ReadDatagram() (DatagramBuffer, string, error)
}
