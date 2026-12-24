package reuse

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
)

type ReadState struct {
	readAccess sync.Mutex
	closed     atomic.Bool
	EOF        bool
	failed     bool

	access  sync.Mutex
	watch   context.Context
	cancel  context.CancelFunc
	handoff func(err error)
}

func (s *ReadState) Begin() error {
	s.readAccess.Lock()
	if s.closed.Load() {
		s.release()
		return net.ErrClosed
	}
	if s.EOF {
		s.release()
		return io.EOF
	}
	return nil
}

func (s *ReadState) End(err error) {
	if err != nil {
		s.EOF = errors.Is(err, io.EOF)
		s.failed = !s.EOF
	}
	s.release()
}

func (s *ReadState) release() {
	err := s.result()
	s.access.Lock()
	handoff := s.handoff
	s.handoff = nil
	s.readAccess.Unlock()
	s.access.Unlock()
	if handoff != nil {
		handoff(err)
	}
}

func (s *ReadState) result() error {
	if s.EOF {
		return io.EOF
	}
	if s.failed {
		return net.ErrClosed
	}
	return nil
}

func (s *ReadState) NotifyClose(transport *Conn, reader RecordReader, callback func()) {
	s.NotifyCloseWithReader(transport, reader.NextRecord, callback)
}

// NotifyCloseWithReader lets the client pin its response buffers while draining.
// Never wait for readAccess under access: a finishing read needs access to
// transfer ownership to Handoff.
func (s *ReadState) NotifyCloseWithReader(transport *Conn, nextRecord func() (*buf.Buffer, error), callback func()) {
	s.access.Lock()
	if s.closed.Load() {
		s.access.Unlock()
		callback()
		return
	}
	if s.watch == nil {
		s.watch, s.cancel = context.WithCancel(context.Background())
		go s.drain(transport, nextRecord)
	}
	context.AfterFunc(s.watch, callback)
	s.access.Unlock()
}

func (s *ReadState) drain(transport *Conn, nextRecord func() (*buf.Buffer, error)) {
	s.readAccess.Lock()
	for !s.closed.Load() && !s.EOF && !s.failed {
		record, err := nextRecord()
		if err != nil {
			if errors.Is(err, io.EOF) {
				transport.notifyClose(s.watch, s.cancel)
			} else {
				s.cancel()
			}
			s.End(err)
			return
		}
		record.Release()
	}
	if !s.closed.Load() {
		if s.EOF {
			transport.notifyClose(s.watch, s.cancel)
		} else {
			s.cancel()
		}
	}
	s.release()
}

// Finish rejects further reads. An active read is left running, use Handoff or Wait
// before reading from the session again.
func (s *ReadState) Finish() (ended bool, reusable bool) {
	s.access.Lock()
	s.closed.Store(true)
	if s.watch != nil {
		s.cancel()
	}
	s.access.Unlock()
	if !s.readAccess.TryLock() {
		return false, true
	}
	defer s.readAccess.Unlock()
	return s.EOF, !s.failed
}

// Handoff passes the session to drain. If a read is active, drain runs before it returns.
func (s *ReadState) Handoff(drain func(err error)) {
	s.access.Lock()
	if !s.readAccess.TryLock() {
		s.handoff = drain
		s.access.Unlock()
		return
	}
	err := s.result()
	s.readAccess.Unlock()
	s.access.Unlock()
	if err != nil {
		drain(err)
	} else {
		go drain(nil)
	}
}

func (s *ReadState) Wait() error {
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	return s.result()
}
