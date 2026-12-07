package bufio

import (
	"bytes"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSplicePartialWriteCounters(t *testing.T) {
	t.Parallel()
	socketPair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	var connections [2]*net.UnixConn
	for index, descriptor := range socketPair {
		file := os.NewFile(uintptr(descriptor), "splice-test")
		conn, connErr := net.FileConn(file)
		file.Close()
		require.NoError(t, connErr)
		t.Cleanup(func() { conn.Close() })
		connErr = conn.SetDeadline(time.Now().Add(5 * time.Second))
		require.NoError(t, connErr)
		connections[index] = conn.(*net.UnixConn)
	}
	input, source := connections[0], connections[1]
	payload := bytes.Repeat([]byte{0x42}, 4*os.Getpagesize())
	err = input.SetWriteBuffer(len(payload) * 2)
	require.NoError(t, err)
	// Separate writes keep the source from splicing one large socket buffer
	// into a single pipe slot.
	for page := range slices.Chunk(payload, os.Getpagesize()) {
		_, err = input.Write(page)
		require.NoError(t, err)
	}
	err = input.CloseWrite()
	require.NoError(t, err)
	// A pipe with one page of capacity forces a partial write even on
	// kernels that accept a full splice into a small Unix socket buffer.
	output, destination, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { output.Close() })
	t.Cleanup(func() { destination.Close() })
	sourceRaw, err := source.SyscallConn()
	require.NoError(t, err)
	destinationRaw, err := destination.SyscallConn()
	require.NoError(t, err)
	var capacity int
	var resizeErr error
	err = destinationRaw.Control(func(fd uintptr) {
		capacity, resizeErr = unix.FcntlInt(fd, unix.F_SETPIPE_SZ, os.Getpagesize())
	})
	require.NoError(t, err)
	require.NoError(t, resizeErr)
	require.Equal(t, os.Getpagesize(), capacity)
	err = destination.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	require.NoError(t, err)
	var readBytes, writeBytes int64
	handled, n, err := splice(sourceRaw, nil, destinationRaw, nil, []N.CountFunc{
		func(n int64) {
			if readBytes == 0 {
				require.Greater(t, n, int64(capacity))
			}
			readBytes += n
		},
	}, []N.CountFunc{
		func(n int64) { writeBytes += n },
	})
	require.True(t, handled)
	require.Error(t, err)
	err = destination.Close()
	require.NoError(t, err)
	received, err := io.ReadAll(output)
	require.NoError(t, err)
	remaining, err := io.ReadAll(source)
	require.NoError(t, err)
	consumed := len(payload) - len(remaining)
	require.NotEmpty(t, received)
	require.Greater(t, consumed, len(received))
	require.Equal(t, payload[:len(received)], received)
	require.Equal(t, int64(consumed), readBytes)
	require.Equal(t, int64(len(received)), writeBytes)
	require.Equal(t, int64(len(received)), n)
}
