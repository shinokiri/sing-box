package snellv4

import (
	"net"
	"testing"
	"testing/synctest"

	"github.com/sagernet/sing-snell/internal/reuse"
)

func TestNotifyCloseBeforeReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		transport := &reuse.Conn{Conn: left}
		session := &reuseSession{Conn: transport, transport: transport, client: &Client{}}
		conn := &reuseConn{Conn: transport, session: session}
		done := make(chan struct{})
		conn.NotifyClose(func() { close(done) })
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("transport is still open")
		default:
		}
		right.Close()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("peer closed before the first reply")
		}
	})
}
