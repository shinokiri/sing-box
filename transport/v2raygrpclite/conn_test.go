package v2raygrpclite

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGunConnLargeDeclaredLength(t *testing.T) {
	// The gRPC envelope is complete, but the inner protobuf length is larger
	// than an int. Read the available bytes without narrowing that length.
	frame := binary.AppendUvarint([]byte{0, 0, 0, 0, 0, 0x0a}, math.MaxUint64)
	frame = append(frame, "abc"...)
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(frame)-5))
	local, peer := net.Pipe()
	conn := newGunConn(local)
	defer conn.Close()
	go func() {
		defer peer.Close()
		peer.Write(frame)
	}()
	for _, expected := range []byte("abc") {
		payload := make([]byte, 1)
		n, err := conn.Read(payload)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Equal(t, expected, payload[0])
	}
	_, err := conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}
