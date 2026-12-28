package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
)

// Keep the HTTP protocol, deadline, concurrency and shutdown tests runnable
// in offline sandboxes where even binding 127.0.0.1 is prohibited.
func integrationServer(t *testing.T, m *Manager) (*Server, error) {
	t.Helper()
	s, err := NewServer(m, 0)
	if !errors.Is(err, syscall.EPERM) || m.GatewayConfig().ApprovalAttestedListener.Enabled {
		return s, err
	}
	t.Log("Loopback sockets unavailable, using net.Pipe HTTP transport")
	s = newServerHandler(m)
	s.listener = &pipeListener{connections: make(chan net.Conn), closed: make(chan struct{})}
	s.httpSrv = newHTTPServer(s)
	m.AddInternalReservedPort(s.Port())
	return s, nil
}

type pipeListener struct {
	connections chan net.Conn
	closed      chan struct{}
	once        sync.Once
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18789} }
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.connections:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (s *Server) testClient() *http.Client {
	l, ok := s.listener.(*pipeListener)
	if !ok {
		return http.DefaultClient
	}
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		select {
		case l.connections <- server:
			return client, nil
		case <-ctx.Done():
		case <-l.closed:
		}
		client.Close()
		server.Close()
		return nil, net.ErrClosed
	}}}
}
