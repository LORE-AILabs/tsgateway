package ingress

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/approvalrelay"
)

type resolverFunc func(context.Context, string) (peerIdentity, error)

func (f resolverFunc) WhoIs(ctx context.Context, address string) (peerIdentity, error) {
	return f(ctx, address)
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIngressRejectsNonApprovalRoutes(t *testing.T) {
	h := handler{
		resolver: resolverFunc(func(context.Context, string) (peerIdentity, error) {
			t.Fatal("non-approval route invoked WhoIs")
			return peerIdentity{}, nil
		}),
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/health"}, {"POST", "/manage/request"}, {"POST", "/shell/exec"}, {"GET", "/manage/enable"},
		{"POST", "/shell/requests"}, {"HEAD", "/manage/requests"}, {"GET", "/manage/requests/"},
		{"GET", "/manage/%72equests"}, {"GET", "/manage//requests"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(route.method, route.path, nil))
		if w.Code != 404 || w.Header().Get("Location") != "" {
			t.Errorf("%s %s got %d %s", route.method, route.path, w.Code, w.Body)
		}
	}
}

func TestIngressDeniesMissingOrUntrustedIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		peer peerIdentity
		err  error
	}{
		{"whois_error", peerIdentity{login: "alice@example.com", node: "nPhone"}, errors.New("no peer")},
		{"whois_timeout", peerIdentity{}, context.DeadlineExceeded},
		{"tagged", peerIdentity{login: "alice@example.com", node: "nPhone", tagged: true}, nil},
		{"missing_identity", peerIdentity{}, nil},
		{"missing_node", peerIdentity{login: "alice@example.com"}, nil},
		{"missing_login", peerIdentity{node: "nPhone", login: " "}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := handler{
				resolver: resolverFunc(func(ctx context.Context, address string) (peerIdentity, error) {
					called = true
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > 5*time.Second || address != "[fd7a:115c:a1e0::2]:1234" {
						t.Fatalf("WhoIs was not called with a bounded context and the socket remote address: %q", address)
					}
					return tc.peer, tc.err
				}),
				client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
					t.Fatal("denied identity was forwarded")
					return nil, errors.New("unexpected forwarding")
				})},
			}
			r := httptest.NewRequest(http.MethodGet, "/manage/requests", nil)
			r.RemoteAddr = "[fd7a:115c:a1e0::2]:1234"
			r.Header.Set("X-Forwarded-For", "100.100.100.100:2345")
			r.Header.Set(approvalrelay.UserHeader, "alice@example.com")
			r.Header.Set(approvalrelay.NodeHeader, "nPhone")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if !called || w.Code != 403 {
				t.Fatalf("expected WhoIs followed by denial, got lookup=%v, %d %s", called, w.Code, w.Body)
			}
		})
	}
}

func TestIngressRelaysOnlyVerifiedHeaders(t *testing.T) {
	const body = `{"request_id":"test"}`
	destination := &url.URL{Scheme: "https", Host: "127.0.0.1:18790"}
	forwarded := false
	h := handler{
		gateway: destination,
		resolver: resolverFunc(func(context.Context, string) (peerIdentity, error) {
			return peerIdentity{login: " alice@example.com ", node: "nPhone"}, nil
		}),
		client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			forwarded = true
			if r.Method != http.MethodPost || r.URL.String() != "https://127.0.0.1:18790/shell/reject?key=a%2Fb" || r.Host != destination.Host {
				t.Fatalf("unexpected relay destination: %s %s (host %s)", r.Method, r.URL, r.Host)
			}
			if got, err := io.ReadAll(r.Body); err != nil || string(got) != body {
				t.Fatalf("unexpected relay body: %q, %v", got, err)
			}
			want := map[string][]string{
				approvalrelay.UserHeader: {"alice@example.com"}, approvalrelay.NodeHeader: {"nPhone"},
				"Authorization": {"Bearer example"}, "Content-Type": {"application/json"},
			}
			for key, values := range want {
				if !slices.Equal(r.Header.Values(key), values) {
					t.Errorf("unexpected values for %s", key)
				}
			}
			if len(r.Header) != len(want) {
				t.Fatal("caller metadata was forwarded")
			}
			return &http.Response{
				StatusCode: 409,
				Body:       io.NopCloser(strings.NewReader(`{"error":"request_expired"}`)),
				Header:     http.Header{"Content-Type": {"application/json"}, "Connection": {"close"}, "Location": {"/private"}, approvalrelay.NodeHeader: {"nPhone"}},
			}, nil
		})},
	}
	r := httptest.NewRequest(http.MethodPost, "/shell/reject?key=a%2Fb", strings.NewReader(body))
	r.Host = "untrusted.example.com"
	r.RemoteAddr = "100.100.100.1:1234"
	r.Header.Set("Authorization", "Bearer example")
	r.Header.Set("Content-Type", "application/json")
	for _, key := range []string{approvalrelay.UserHeader, approvalrelay.NodeHeader, "Tailscale-User-Login", "X-Forwarded-For", "Forwarded", "X-Remote-User", "Connection"} {
		r.Header.Add(key, "caller-controlled")
		r.Header.Add(key, "second-value")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !forwarded || w.Code != 409 || w.Body.String() != `{"error":"request_expired"}` ||
		len(w.Header()) != 1 || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected relay response: forwarded=%v, %d %s, headers %v", forwarded, w.Code, w.Body, w.Header())
	}

	forwarded = false
	r = httptest.NewRequest(http.MethodPost, "/shell/reject", strings.NewReader(strings.Repeat("x", approvalrelay.MaxBodyBytes+1)))
	r.RemoteAddr = "100.100.100.1:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if forwarded || w.Code != 413 {
		t.Fatalf("oversized request: forwarded=%v, %d %s", forwarded, w.Code, w.Body)
	}
}

func TestIngressUnifiedApprovalsRelayAndSecondaryAuthIsolation(t *testing.T) {
	destination := &url.URL{Scheme: "https", Host: "127.0.0.1:18790"}

	// 1. /approvals/* routes are allowed and forward X-Secondary-Authorization alongside Authorization.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/approvals/requests"},
		{http.MethodPost, "/approvals/enable"},
		{http.MethodPost, "/approvals/reject"},
		{http.MethodPost, "/approvals/disable"},
	} {
		forwarded := false
		h := handler{
			gateway: destination,
			resolver: resolverFunc(func(context.Context, string) (peerIdentity, error) {
				return peerIdentity{login: "alice@example.com", node: "nPhone"}, nil
			}),
			client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				forwarded = true
				if got := r.Header.Get(approvalrelay.SecondaryAuthHeader); got != "Bearer second-token" {
					t.Errorf("%s %s missing secondary auth header: got %q", tc.method, tc.path, got)
				}
				return &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
					Header:     http.Header{"Content-Type": {"application/json"}},
				}, nil
			})},
		}
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = "100.100.100.1:1234"
		r.Header.Set("Authorization", "Bearer first-token")
		r.Header.Set(approvalrelay.SecondaryAuthHeader, "Bearer second-token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if !forwarded || w.Code != 200 {
			t.Fatalf("%s %s expected forwarded 200, got forwarded=%v code=%d", tc.method, tc.path, forwarded, w.Code)
		}
	}

	// 2. Legacy single-scope approval routes must NOT forward X-Secondary-Authorization.
	h := handler{
		gateway: destination,
		resolver: resolverFunc(func(context.Context, string) (peerIdentity, error) {
			return peerIdentity{login: "alice@example.com", node: "nPhone"}, nil
		}),
		client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			if len(r.Header.Values(approvalrelay.SecondaryAuthHeader)) != 0 {
				t.Fatalf("legacy route must not forward %s", approvalrelay.SecondaryAuthHeader)
			}
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Header:     http.Header{"Content-Type": {"application/json"}},
			}, nil
		})},
	}
	r := httptest.NewRequest(http.MethodGet, "/manage/requests", nil)
	r.RemoteAddr = "100.100.100.1:1234"
	r.Header.Set("Authorization", "Bearer first-token")
	r.Header.Set(approvalrelay.SecondaryAuthHeader, "Bearer stripped-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("legacy route expected 200, got %d", w.Code)
	}
}
