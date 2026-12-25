package main

import (
	"anytls/proxy/padding"
	"anytls/proxy/session"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"runtime/debug"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/sirupsen/logrus"
)

const authReadTimeout = 15 * time.Second

func handleTcpConnection(ctx context.Context, c net.Conn, s *myServer) {
	defer func() {
		if r := recover(); r != nil {
			logrus.Errorln("[BUG]", r, string(debug.Stack()))
		}
	}()

	c = tls.Server(c, s.tlsConfig)
	defer c.Close()

	_ = c.SetReadDeadline(time.Now().Add(authReadTimeout))

	var authHeader [34]byte
	n, err := io.ReadFull(c, authHeader[:])
	if err != nil {
		if n > 0 {
			fallbackBuf := buf.NewSize(n)
			_, _ = fallbackBuf.Write(authHeader[:n])
			fallback(ctx, bufio.NewCachedConn(c, fallbackBuf))
			fallbackBuf.Release()
		} else {
			logrus.Debugln("auth ReadFull:", err)
		}
		return
	}
	if subtle.ConstantTimeCompare(authHeader[:32], passwordSha256) != 1 {
		fallbackBuf := buf.NewSize(len(authHeader))
		_, _ = fallbackBuf.Write(authHeader[:])
		fallback(ctx, bufio.NewCachedConn(c, fallbackBuf))
		fallbackBuf.Release()
		return
	}
	paddingLen := binary.BigEndian.Uint16(authHeader[32:34])
	if paddingLen > 0 {
		if _, err = io.CopyN(io.Discard, c, int64(paddingLen)); err != nil {
			logrus.Debugln("padding0 ReadFull:", err)
			return
		}
	}

	_ = c.SetReadDeadline(time.Time{})

	session := session.NewServerSession(c, func(stream *session.Stream) {
		defer func() {
			if r := recover(); r != nil {
				logrus.Errorln("[BUG]", r, string(debug.Stack()))
			}
		}()
		defer stream.Close()

		destination, err := M.SocksaddrSerializer.ReadAddrPort(stream)
		if err != nil {
			logrus.Debugln("ReadAddrPort:", err)
			return
		}

		if destination.Fqdn == uot.MagicAddress || destination.Fqdn == uot.LegacyMagicAddress {
			proxyOutboundUoT(ctx, stream, destination)
		} else {
			proxyOutboundTCP(ctx, stream, destination)
		}
	}, &padding.DefaultPaddingFactory)
	session.Run()
	session.Close()
}

func fallback(ctx context.Context, c net.Conn) {
	// 暂未实现
	logrus.Debugln("fallback:", c.RemoteAddr())
}
