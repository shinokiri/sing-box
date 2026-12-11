package http2client

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func newTestStream(t *testing.T, released func()) (*StreamConn, context.Context) {
	ctx, cancel := context.WithCancel(t.Context())
	body, writer := net.Pipe()
	stream := &StreamConn{
		requestBody: body,
		writer:      writer,
		created:     make(chan struct{}),
		cancel:      cancel,
		onClose:     released,
	}
	t.Cleanup(func() { stream.Close() })
	return stream, ctx
}

func TestStreamConnCloseBeforeSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var releases atomic.Int32
		stream, ctx := newTestStream(t, func() { releases.Add(1) })
		result := make(chan error, 1)
		go func() {
			_, err := stream.Read(make([]byte, 1))
			result <- err
		}()
		synctest.Wait()
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read after close returned %v", err)
			}
		default:
			t.Error("close left a read waiting for the response")
		}
		body, writer := io.Pipe()
		defer writer.Close()
		stream.setup(body, nil)
		if _, err := writer.Write([]byte("late response")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("write to late response body returned %v", err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != context.Canceled || releases.Load() != 1 {
			t.Fatalf("context error %v, stream released %d times", ctx.Err(), releases.Load())
		}
	})
}

func TestStreamConnSetupPublishesResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, _ := newTestStream(t, func() {})
		buffer := make([]byte, 1)
		result := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(stream, buffer)
			result <- err
		}()
		synctest.Wait()
		stream.setup(io.NopCloser(strings.NewReader("x")), nil)
		if err := <-result; err != nil || string(buffer) != "x" {
			t.Fatalf("read returned %q, %v", buffer, err)
		}
	})
}

func TestStreamConnSetupPublishesError(t *testing.T) {
	stream, _ := newTestStream(t, func() {})
	want := errors.New("response failed")
	stream.setup(nil, want)
	if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, want) {
		t.Fatalf("read returned %v, want %v", err, want)
	}
}
