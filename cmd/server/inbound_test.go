package main

import (
	"anytls/proxy/padding"
	"anytls/proxy/session"
	"anytls/util"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestHandleTcpConnectionFragmentedAuth(t *testing.T) {
	sum := sha256.Sum256([]byte("test-secret-password"))
	passwordSha256 = sum[:]

	cert, err := util.GenerateKeyPair(time.Now, "127.0.0.1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	srv := NewMyServer(&tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert, nil
		},
	})

	// Local echo target for outbound proxy verification.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cRaw, sRaw := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go handleTcpConnection(ctx, sRaw, srv)

	tlsConn := tls.Client(cRaw, &tls.Config{InsecureSkipVerify: true})
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS Handshake: %v", err)
	}

	// Send auth header split across two TLS records to verify ReadFull handling.
	auth := make([]byte, 32+2+30)
	copy(auth[:32], passwordSha256)
	binary.BigEndian.PutUint16(auth[32:34], 30)
	if _, err := tlsConn.Write(auth[:16]); err != nil {
		t.Fatalf("write part 1: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := tlsConn.Write(auth[16:]); err != nil {
		t.Fatalf("write part 2: %v", err)
	}

	// Now open a session and verify the server accepted the fragmented auth.
	cliSess := session.NewClientSession(tlsConn, &padding.DefaultPaddingFactory)
	cliSess.Run()
	defer cliSess.Close()

	stream, err := cliSess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()

	// Write SOCKS5 IPv4 destination address for ln.Addr().
	tcpAddr := ln.Addr().(*net.TCPAddr)
	addrFrame := []byte{0x01} // IPv4
	addrFrame = append(addrFrame, tcpAddr.IP.To4()...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(tcpAddr.Port))
	addrFrame = append(addrFrame, portBytes...)

	payload := append(addrFrame, []byte("hello-fragmented")...)
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("stream.Write: %v", err)
	}

	reply := make([]byte, len("hello-fragmented"))
	_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(stream, reply); err != nil {
		t.Fatalf("ReadFull failed (fragmented auth likely dropped): %v", err)
	}
	if string(reply) != "hello-fragmented" {
		t.Fatalf("got %q, want %q", string(reply), "hello-fragmented")
	}
}
