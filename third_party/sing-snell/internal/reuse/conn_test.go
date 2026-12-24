package reuse

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

type countedIdleConn struct {
	net.Conn
	reads atomic.Int32
}

func (c *countedIdleConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(p)
}

func TestIdleReadSurvivesBufferedCheckout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		raw := &countedIdleConn{Conn: left}
		transport := &Conn{Conn: raw}
		var state atomic.Uint32
		state.Store(uint32(StateActive))
		for range 2 {
			if !transport.Ready(&state, StateActive) {
				t.Fatal("could not enter idle state")
			}
			synctest.Wait()
			if n := raw.reads.Load(); n != 1 {
				t.Fatalf("started %d idle reads", n)
			}
			if !state.CompareAndSwap(uint32(StateReady), uint32(StateActive)) {
				t.Fatal("could not check out healthy transport")
			}
			// A response that the decoder prefetched needs no transport read.
		}
		go func() { right.Write([]byte("ok")) }()
		var response [2]byte
		if _, err := io.ReadFull(transport, response[:]); err != nil || string(response[:]) != "ok" {
			t.Fatalf("resumed stream %q: %v", response, err)
		}
	})
}

func TestNotifyCloseSharesIdleRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		raw := &countedIdleConn{Conn: left}
		var closed, notified atomic.Int32
		transport := &Conn{Conn: raw, OnIdleClose: func() { closed.Add(1) }}
		var state atomic.Uint32
		state.Store(uint32(StateActive))
		var read ReadState
		if err := read.Begin(); err != nil {
			t.Fatal(err)
		}
		read.End(io.EOF)
		read.NotifyCloseWithReader(transport, nil, func() { notified.Add(1) })
		synctest.Wait()
		if !transport.Ready(&state, StateActive) {
			t.Fatal("could not return the session to the pool")
		}
		synctest.Wait()
		if raw.reads.Load() != 1 || notified.Load() != 0 {
			t.Fatal("logical EOF must start just one transport read and keep the relay open")
		}
		right.Close()
		synctest.Wait()
		if State(state.Load()) != StateClosed || notified.Load() != 1 || closed.Load() != 1 {
			t.Fatal("transport EOF must close the idle session and notify the relay once")
		}
	})
}

func TestNotifyCloseDuringReadHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var read ReadState
		if err := read.Begin(); err != nil {
			t.Fatal(err)
		}
		notified := make(chan struct{})
		read.NotifyCloseWithReader(nil, nil, func() { close(notified) })
		if ended, reusable := read.Finish(); ended || !reusable {
			t.Fatal("the active read should be handed off")
		}
		done := make(chan error, 1)
		read.Handoff(func(err error) { done <- err })
		<-notified
		if len(done) != 0 {
			t.Fatal("the watcher must stop without taking ownership from the active read")
		}
		read.End(io.EOF)
		synctest.Wait()
		if len(done) != 1 || <-done != io.EOF {
			t.Fatal("handoff missed the final read result")
		}
	})
}
