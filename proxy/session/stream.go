package session

import (
	"anytls/proxy/pipe"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Stream implements net.Conn
type Stream struct {
	id uint32

	sess *Session

	pipeR         *pipe.PipeReader
	pipeW         *pipe.PipeWriter
	writeDeadline pipe.PipeDeadline

	dieOnce   sync.Once
	dieMu     sync.Mutex
	dieHook   func()
	dieClosed bool
	dieErr    error

	reportOnce sync.Once
}

// newStream initiates a Stream struct
func newStream(id uint32, sess *Session) *Stream {
	s := new(Stream)
	s.id = id
	s.sess = sess
	s.pipeR, s.pipeW = pipe.Pipe()
	s.writeDeadline = pipe.MakePipeDeadline()
	return s
}

func (s *Stream) getDieErr() error {
	s.dieMu.Lock()
	err := s.dieErr
	s.dieMu.Unlock()
	return err
}

func (s *Stream) setDieHook(fn func()) {
	s.dieMu.Lock()
	alreadyClosed := s.dieClosed
	if !alreadyClosed {
		s.dieHook = fn
	}
	s.dieMu.Unlock()
	if alreadyClosed && fn != nil {
		fn()
	}
}

func (s *Stream) takeDieHook() func() {
	s.dieMu.Lock()
	s.dieClosed = true
	hook := s.dieHook
	s.dieHook = nil
	s.dieMu.Unlock()
	return hook
}

// Read implements net.Conn
func (s *Stream) Read(b []byte) (n int, err error) {
	n, err = s.pipeR.Read(b)
	if n == 0 {
		if dieErr := s.getDieErr(); dieErr != nil {
			err = dieErr
		}
	}
	return
}

// Write implements net.Conn
func (s *Stream) Write(b []byte) (n int, err error) {
	select {
	case <-s.writeDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if dieErr := s.getDieErr(); dieErr != nil {
		return 0, dieErr
	}
	n, err = s.sess.writeDataFrame(s.id, b)
	return
}

// Close implements net.Conn
func (s *Stream) Close() error {
	return s.closeWithError(io.ErrClosedPipe)
}

// closeLocally only closes Stream and don't notify remote peer
func (s *Stream) closeLocally() {
	var once bool
	s.dieOnce.Do(func() {
		s.dieMu.Lock()
		s.dieErr = net.ErrClosed
		s.dieMu.Unlock()
		s.pipeR.Close()
		once = true
	})
	if once {
		if hook := s.takeDieHook(); hook != nil {
			hook()
		}
	}
}

func (s *Stream) closeWithError(err error) error {
	var once bool
	s.dieOnce.Do(func() {
		s.dieMu.Lock()
		s.dieErr = err
		s.dieMu.Unlock()
		s.pipeR.Close()
		once = true
	})
	if once {
		closeErr := s.sess.streamClosed(s.id)
		if hook := s.takeDieHook(); hook != nil {
			hook()
		}
		return closeErr
	} else {
		return s.getDieErr()
	}
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	return s.pipeR.SetReadDeadline(t)
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return nil
}

func (s *Stream) SetDeadline(t time.Time) error {
	s.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}

// LocalAddr satisfies net.Conn interface
func (s *Stream) LocalAddr() net.Addr {
	if ts, ok := s.sess.conn.(interface {
		LocalAddr() net.Addr
	}); ok {
		return ts.LocalAddr()
	}
	return nil
}

// RemoteAddr satisfies net.Conn interface
func (s *Stream) RemoteAddr() net.Addr {
	if ts, ok := s.sess.conn.(interface {
		RemoteAddr() net.Addr
	}); ok {
		return ts.RemoteAddr()
	}
	return nil
}

// HandshakeFailure should be called when Server fail to create outbound proxy
func (s *Stream) HandshakeFailure(err error) error {
	var once bool
	s.reportOnce.Do(func() {
		once = true
	})
	if once && err != nil && s.sess.peerVersion.Load() >= 2 {
		f := newFrame(cmdSYNACK, s.id)
		msg := []byte(err.Error())
		if len(msg) > maxFrameDataSize {
			msg = msg[:maxFrameDataSize]
		}
		f.data = msg
		if _, err := s.sess.writeControlFrame(f); err != nil {
			return err
		}
	}
	return nil
}

// HandshakeSuccess should be called when Server success to create outbound proxy
func (s *Stream) HandshakeSuccess() error {
	var once bool
	s.reportOnce.Do(func() {
		once = true
	})
	if once && s.sess.peerVersion.Load() >= 2 {
		if _, err := s.sess.writeControlFrame(newFrame(cmdSYNACK, s.id)); err != nil {
			return err
		}
	}
	return nil
}
