package netutil

import (
	"context"
	"fmt"
	"net"
	"time"
)

var loopbackDialer = net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}

// DialLoopback accepts only a literal IPv4 loopback address and does no DNS resolution.
func DialLoopback(ctx context.Context, _, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return nil, fmt.Errorf("refusing non-loopback address %q", addr)
	}
	return loopbackDialer.DialContext(ctx, "tcp4", addr)
}

// ListenLoopback binds exclusively on 127.0.0.1:<port> (port 0 selects an ephemeral loopback port).
// On Windows, SO_EXCLUSIVEADDRUSE is enforced so another local process cannot hijack the port.
func ListenLoopback(port int) (net.Listener, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	lc := net.ListenConfig{
		Control: exclusiveControl,
	}
	return lc.Listen(context.Background(), "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
}

// CheckPortsStopped verifies that none of the given loopback ports are currently bound.
// Returns a slice of open listeners (caller must close them via the returned cleanup func).
func HoldStoppedPorts(ports ...int) (func(), error) {
	var held []net.Listener
	cleanup := func() {
		for _, ln := range held {
			_ = ln.Close()
		}
	}
	for _, port := range ports {
		ln, err := ListenLoopback(port)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("port %d is still in use: %w", port, err)
		}
		held = append(held, ln)
	}
	return cleanup, nil
}
