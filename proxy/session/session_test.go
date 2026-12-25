package session

import (
	"anytls/proxy/padding"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/atomic"
)

func newPaddingAtom(raw []byte) *atomic.TypedValue[*padding.PaddingFactory] {
	var a atomic.TypedValue[*padding.PaddingFactory]
	if raw == nil {
		a.Store(padding.DefaultPaddingFactory.Load())
	} else {
		f := padding.NewPaddingFactory(raw)
		if f == nil {
			panic("invalid test padding scheme")
		}
		a.Store(f)
	}
	return &a
}

func startEchoPair(t *testing.T, clientPad, serverPad *atomic.TypedValue[*padding.PaddingFactory]) (*Session, *Session) {
	t.Helper()
	cConn, sConn := net.Pipe()
	server := NewServerSession(sConn, func(stream *Stream) {
		defer stream.Close()
		_ = stream.HandshakeSuccess()
		_, _ = io.Copy(stream, stream)
	}, serverPad)
	go server.Run()

	client := NewClientSession(cConn, clientPad)
	client.Run()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

func TestStreamLargePayloadNoUint16Truncation(t *testing.T) {
	client, _ := startEchoPair(t, newPaddingAtom(nil), newPaddingAtom(nil))

	stream, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()

	// Payload larger than math.MaxUint16 (65535) triggers uint16 length wrap if unchunked.
	payload := make([]byte, 150000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		errCh <- err
	}()

	got := make([]byte, len(payload))
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("ReadFull failed (likely frame desync/truncation): %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echoed payload mismatch")
	}
}

func TestPaddingUpdateIsolatedPerClient(t *testing.T) {
	origGlobal := padding.DefaultPaddingFactory.Load()
	customServerScheme := []byte("stop=2\n0=16-16\n1=64-64\n")

	clientPad := newPaddingAtom(nil)
	serverPad := newPaddingAtom(customServerScheme)
	client, _ := startEchoPair(t, clientPad, serverPad)

	stream, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	msg := []byte("hello-anytls")
	if _, err := stream.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	stream.Close()

	// Give recvLoop a moment to process cmdUpdatePaddingScheme.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if clientPad.Load().Md5 == serverPad.Load().Md5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if clientPad.Load().Md5 != serverPad.Load().Md5 {
		t.Fatalf("expected client's own padding factory to update to server scheme")
	}
	if padding.DefaultPaddingFactory.Load().Md5 != origGlobal.Md5 {
		t.Fatalf("server cmdUpdatePaddingScheme polluted global DefaultPaddingFactory")
	}
}

func TestConcurrentStreamsAndPoolRaceFree(t *testing.T) {
	clientPad := newPaddingAtom(nil)
	serverPad := newPaddingAtom(nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := NewClient(ctx, func(ctx context.Context) (net.Conn, error) {
		cConn, sConn := net.Pipe()
		srv := NewServerSession(sConn, func(stream *Stream) {
			defer stream.Close()
			_ = stream.HandshakeSuccess()
			_, _ = io.Copy(stream, stream)
		}, serverPad)
		go srv.Run()
		return cConn, nil
	}, clientPad, 30*time.Second, 30*time.Second, 2, false)
	defer client.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				conn, err := client.CreateStream(ctx)
				if err != nil {
					t.Errorf("CreateStream(%d,%d): %v", id, j, err)
					return
				}
				payload := []byte("ping-pong-test-payload")
				if _, err := conn.Write(payload); err != nil {
					t.Errorf("Write(%d,%d): %v", id, j, err)
					conn.Close()
					return
				}
				reply := make([]byte, len(payload))
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(conn, reply); err != nil {
					t.Errorf("ReadFull(%d,%d): %v", id, j, err)
					conn.Close()
					return
				}
				if !bytes.Equal(payload, reply) {
					t.Errorf("mismatch(%d,%d)", id, j)
				}
				conn.Close()
			}
		}(i)
	}
	wg.Wait()
}
