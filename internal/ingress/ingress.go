// Package ingress runs the approval-only Tailscale node and its mTLS relay.
package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
	"github.com/LORE-AILabs/tsgateway/internal/netutil"
	"tailscale.com/client/local"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

type localResolver struct{ client *local.Client }

func (l localResolver) WhoIs(ctx context.Context, remoteAddr string) (peerIdentity, error) {
	peer, err := l.client.WhoIs(ctx, remoteAddr)
	if err != nil || peer == nil || peer.Node == nil || peer.UserProfile == nil {
		return peerIdentity{}, err
	}
	return peerIdentity{login: peer.UserProfile.LoginName, node: string(peer.Node.StableID), tagged: peer.Node.IsTagged()}, nil
}

// Run starts only the approval ingress and stops it when ctx is canceled.
func Run(ctx context.Context, c config.ApprovalIngressConfig) error {
	destination, err := c.Validate()
	if err != nil {
		return err
	}
	cert, roots, err := netutil.LoadTLSIdentity(c.ClientCertFile, c.ClientKeyFile, c.GatewayCAFile)
	if err != nil {
		return fmt.Errorf("approval_ingress mTLS: %w", err)
	}
	key, err := fsutil.ReadPrivateFile(c.AuthKeyFile)
	if err != nil {
		return fmt.Errorf("read approval_ingress auth_key_file: %w", err)
	}
	authKey := strings.TrimSpace(string(key))
	clear(key)
	if authKey == "" {
		return errors.New("approval_ingress.auth_key_file is empty")
	}
	if err := fsutil.EnsurePrivateDir(c.StateDir); err != nil {
		return fmt.Errorf("protect approval_ingress.state_dir: %w", err)
	}

	node := &tsnet.Server{
		Hostname: c.Hostname,
		Dir:      c.StateDir,
		AuthKey:  authKey,
		// Enrollment uses the configured key and state. Suppress interactive login URLs.
		UserLogf: logger.Discard,
	}
	localClient, err := node.LocalClient()
	defer node.Close()
	if err != nil {
		return fmt.Errorf("start approval ingress Tailscale node: %w", err)
	}
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	listener, err := listenTLS(startup, node, c.ListenAddr)
	cancel()
	if err != nil {
		return fmt.Errorf("listen on the approval ingress Tailscale node: %w", err)
	}
	defer listener.Close()

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      roots,
			MinVersion:   tls.VersionTLS12,
		},
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	defer transport.CloseIdleConnections()
	server := &http.Server{
		Handler: handler{resolver: localResolver{localClient}, gateway: destination, client: &http.Client{
			Transport:     transport,
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}},
		ReadHeaderTimeout:            10 * time.Second,
		ReadTimeout:                  httputil.RequestReadTimeout,
		WriteTimeout:                 35 * time.Second,
		IdleTimeout:                  60 * time.Second,
		MaxHeaderBytes:               16 * 1024,
		DisableGeneralOptionsHandler: true,
	}

	log.Printf("Approval ingress listening on the tailnet at %s", c.ListenAddr)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err := <-served:
		_ = server.Close()
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}

// tsnet.ListenTLS waits for enrollment using a background context. Bound the
// application's wait and let Run close the node if startup is canceled.
func listenTLS(ctx context.Context, node *tsnet.Server, addr string) (net.Listener, error) {
	type result struct {
		listener net.Listener
		err      error
	}
	ready := make(chan result)
	go func() {
		listener, err := node.ListenTLS("tcp", addr)
		select {
		case ready <- result{listener, err}:
		case <-ctx.Done():
			if listener != nil {
				_ = listener.Close()
			}
		}
	}()
	select {
	case r := <-ready:
		return r.listener, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
