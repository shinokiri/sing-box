package http2client

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func newTestStream(t *testing.T) (*StreamConn, *http2.Framer) {
	t.Helper()
	local, peer := net.Pipe()
	client := NewClient(Config{}, func(context.Context) (net.Conn, bool, error) {
		return local, true, nil
	})
	t.Cleanup(func() {
		client.Close()
		peer.Close()
	})
	stream, fallback, err := client.Open(t.Context(), Request{Method: http.MethodConnect, Authority: "example.org:443"})
	require.NoError(t, err)
	require.Nil(t, fallback)
	t.Cleanup(func() { stream.Close() })
	preface := make([]byte, len(http2.ClientPreface))
	_, err = io.ReadFull(peer, preface)
	require.NoError(t, err)
	require.Equal(t, http2.ClientPreface, string(preface))
	framer := http2.NewFramer(peer, peer)
	// A zero send window also lets us exercise a writer waiting for credit.
	require.NoError(t, framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}))
	for {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		if headers, ok := frame.(*http2.HeadersFrame); ok {
			require.Equal(t, stream.id, headers.StreamID)
			break
		}
	}
	synctest.Wait()
	return stream, framer
}

func sendStatus(t *testing.T, framer *http2.Framer, id uint32, status string) {
	t.Helper()
	var block bytes.Buffer
	require.NoError(t, hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: status}))
	require.NoError(t, framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true, BlockFragment: block.Bytes()}))
}

func TestStreamConnCloseBeforeResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, peer := newTestStream(t)
		results := make(chan error, 3)
		go func() { results <- stream.WaitResponse(t.Context()) }()
		go func() {
			_, err := stream.Read(make([]byte, 1))
			results <- err
		}()
		go func() {
			_, err := stream.Write([]byte("x"))
			results <- err
		}()
		synctest.Wait()
		require.Empty(t, results)
		require.NoError(t, stream.Close())
		require.NoError(t, stream.Close())
		synctest.Wait()
		require.Len(t, results, 3)
		for range 3 {
			require.ErrorIs(t, <-results, net.ErrClosed)
		}
		// The response can already be in flight when we send RST_STREAM.
		sendStatus(t, peer, stream.id, "200")
		require.NoError(t, peer.WriteData(stream.id, true, []byte("late")))
		synctest.Wait()
		require.ErrorIs(t, stream.WaitResponse(t.Context()), net.ErrClosed)
		require.Empty(t, stream.queue)
		require.Empty(t, stream.conn.streams)
		require.False(t, stream.conn.isClosed())
	})
}

func TestStreamConnResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, peer := newTestStream(t)
		buffer := make([]byte, 1)
		result := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(stream, buffer)
			result <- err
		}()
		synctest.Wait()
		sendStatus(t, peer, stream.id, "200")
		require.NoError(t, stream.WaitResponse(t.Context()))
		require.NoError(t, peer.WriteData(stream.id, true, []byte("x")))
		require.NoError(t, <-result)
		require.Equal(t, "x", string(buffer))
		_, err := stream.Read(buffer)
		require.ErrorIs(t, err, io.EOF)
	})
}

func TestStreamConnResponseError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, peer := newTestStream(t)
		sendStatus(t, peer, stream.id, "404")
		require.ErrorIs(t, stream.WaitResponse(t.Context()), StatusError(404))
		_, err := stream.Read(make([]byte, 1))
		require.ErrorIs(t, err, StatusError(404))
	})
}
