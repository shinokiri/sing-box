package reuse

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type Conn struct {
	net.Conn
	OnIdleClose func()
	access      sync.Mutex
	watch       *watch
}

type watch struct {
	state *atomic.Uint32
	done  chan struct{}
	data  [1]byte
	n     int
	err   error
}

func (w *watch) ended() bool {
	select {
	case <-w.done:
		return w.n == 0 && w.err != nil && !E.IsTimeout(w.err)
	default:
		return false
	}
}

func (c *Conn) Ready(state *atomic.Uint32, from State) bool {
	c.access.Lock()
	if c.watch != nil && c.watch.ended() {
		closed := state.CompareAndSwap(uint32(from), uint32(StateClosed))
		c.access.Unlock()
		if closed {
			c.closeIdle()
		}
		return false
	}
	if !state.CompareAndSwap(uint32(from), uint32(StateReady)) {
		c.access.Unlock()
		return false
	}
	c.watchLocked().state = state
	c.access.Unlock()
	return true
}

// A prefetched response can complete a whole request without consuming the
// previous watch. The idle pool and relay must share that one transport read.
func (c *Conn) watchLocked() *watch {
	if c.watch != nil {
		return c.watch
	}
	idle := &watch{done: make(chan struct{})}
	c.watch = idle
	go func() {
		idle.n, idle.err = c.Conn.Read(idle.data[:])
		c.access.Lock()
		closed := c.watch == idle && idle.state != nil && idle.state.CompareAndSwap(uint32(StateReady), uint32(StateClosed))
		close(idle.done)
		c.access.Unlock()
		if closed {
			c.closeIdle()
		}
	}()
	return idle
}

func (c *Conn) notifyClose(ctx context.Context, cancel context.CancelFunc) {
	c.access.Lock()
	idle := c.watchLocked()
	c.access.Unlock()
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-idle.done:
		}
		if idle.err == nil || ctx.Err() != nil {
			return
		}
		if !errors.Is(idle.err, io.EOF) {
			cancel()
		} else if stop := N.NotifyClose(c.Conn, cancel); stop != nil {
			context.AfterFunc(ctx, stop)
		}
	}()
}

func (c *Conn) closeIdle() {
	c.Conn.Close()
	if c.OnIdleClose != nil {
		c.OnIdleClose()
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.access.Lock()
	idle := c.watch
	c.watch = nil
	c.access.Unlock()
	if idle == nil {
		return c.Conn.Read(p)
	}
	<-idle.done
	if idle.n == 0 && E.IsTimeout(idle.err) {
		return c.Conn.Read(p)
	}
	return copy(p, idle.data[:idle.n]), idle.err
}

func (c *Conn) Upstream() any {
	return c.Conn
}

func (c *Conn) WriterReplaceable() bool {
	return true
}

var (
	_ common.WithUpstream  = (*Conn)(nil)
	_ N.WriterWithUpstream = (*Conn)(nil)
)
