package ingress

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
	"github.com/LORE-AILabs/tsgateway/internal/httputil"
)

type peerIdentity struct {
	login, node string
	tagged      bool
}

type whoIsResolver interface {
	WhoIs(context.Context, string) (peerIdentity, error)
}

type handler struct {
	resolver whoIsResolver
	gateway  *url.URL
	client   *http.Client
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !approvalrelay.Allows(r) {
		httputil.IgnoreRequestBody(w, r)
		httputil.WriteError(w, httputil.NewError(http.StatusNotFound, "route_not_found", ""))
		return
	}
	user, node := h.peerIdentity(r)
	if user == "" || node == "" {
		httputil.IgnoreRequestBody(w, r)
		httputil.WriteError(w, httputil.NewError(http.StatusForbidden, "approver_identity_denied", ""))
		return
	}

	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		body, err = httputil.ReadBodyBytes(w, r, approvalrelay.MaxBodyBytes, false)
		if err != nil {
			httputil.WriteError(w, err)
			return
		}
	}
	endpoint := *h.gateway
	endpoint.Path = r.URL.Path
	endpoint.RawQuery = r.URL.RawQuery
	endpoint.ForceQuery = r.URL.ForceQuery
	out, err := http.NewRequestWithContext(r.Context(), r.Method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		httputil.WriteError(w, httputil.NewError(http.StatusBadRequest, "invalid_request", ""))
		return
	}

	// Build fresh headers so caller-controlled identity and hop metadata cannot cross the relay.
	allowedHeaders := []string{"Authorization", "Content-Type"}
	if strings.HasPrefix(r.URL.Path, "/approvals/") {
		allowedHeaders = append(allowedHeaders, approvalrelay.SecondaryAuthHeader)
	}
	for _, key := range allowedHeaders {
		for _, value := range r.Header.Values(key) {
			out.Header.Add(key, value)
		}
	}
	out.Header.Set(approvalrelay.UserHeader, user)
	out.Header.Set(approvalrelay.NodeHeader, node)
	response, err := h.client.Do(out)
	if err != nil {
		httputil.WriteError(w, httputil.NewError(http.StatusBadGateway, "approval_gateway_unavailable", ""))
		return
	}
	defer response.Body.Close()

	// Only the response headers used by the approval API cross the relay.
	for _, key := range []string{"Content-Type", "Cache-Control", "X-Content-Type-Options", "WWW-Authenticate"} {
		for _, value := range response.Header.Values(key) {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

func (h handler) peerIdentity(r *http.Request) (string, string) {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || addr.Addr().Unmap().IsLoopback() || addr.Port() == 0 {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	peer, err := h.resolver.WhoIs(ctx, r.RemoteAddr)
	if err != nil || ctx.Err() != nil || peer.tagged {
		return "", ""
	}
	user := strings.TrimSpace(peer.login)
	node := peer.node
	if strings.TrimSpace(node) != node || strings.ContainsAny(user, ",\r\n") || strings.ContainsAny(node, ",\r\n") {
		return "", ""
	}
	return user, node
}
