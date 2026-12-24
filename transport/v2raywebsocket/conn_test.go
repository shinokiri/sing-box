package v2raywebsocket

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/ws"

	"github.com/stretchr/testify/require"
)

func TestCloseInterruptsBlockedIO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close()
		conn := NewConn(client, nil, ws.StateClientSide)
		defer client.Close()
		readDone, writeDone := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 1))
			readDone <- err
		}()
		go func() {
			_, err := conn.Write([]byte("blocked payload"))
			writeDone <- err
		}()
		synctest.Wait()
		start := time.Now()
		closed := make(chan error, 1)
		go func() { closed <- conn.Close() }()
		synctest.Wait()
		select {
		case err := <-closed:
			require.NoError(t, err)
		default:
			t.Fatal("Close blocked instead of interrupting pending I/O")
		}
		require.Zero(t, time.Since(start), "Close must interrupt I/O without waiting to send a close frame")
		require.Error(t, <-readDone)
		require.Error(t, <-writeDone)
	})
}

func TestNotifyClose(t *testing.T) {
	for _, initiator := range []string{"local", "peer"} {
		t.Run(initiator, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				defer peer.Close()
				conn := NewConn(client, nil, ws.StateClientSide)
				defer conn.Close()
				notifications := make(chan struct{}, 3)
				notify := func() { notifications <- struct{}{} }
				conn.NotifyClose(notify)
				conn.NotifyClose(notify)
				synctest.Wait()
				require.Empty(t, notifications)
				if initiator == "peer" {
					payload := ws.NewCloseFrameBody(ws.StatusNormalClosure, "")
					require.NoError(t, ws.WriteFrame(peer, ws.NewCloseFrame(payload)))
					reply, err := ws.ReadFrame(peer)
					require.NoError(t, err)
					require.Equal(t, ws.OpClose, reply.Header.OpCode)
					require.True(t, reply.Header.Masked)
					ws.Cipher(reply.Payload, reply.Header.Mask, 0)
					require.Equal(t, payload, reply.Payload)
				} else {
					start := time.Now()
					require.NoError(t, conn.Close())
					require.Zero(t, time.Since(start))
				}
				synctest.Wait()
				require.Len(t, notifications, 2)
				conn.NotifyClose(notify)
				require.Len(t, notifications, 3)
			})
		})
	}
}
