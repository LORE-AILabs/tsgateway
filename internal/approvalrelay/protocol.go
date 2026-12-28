// Package approvalrelay defines the protocol shared by the ingress and gateway.
package approvalrelay

import "net/http"

const (
	UserHeader          = "X-Gateway-Verified-User"
	NodeHeader          = "X-Gateway-Verified-Node"
	SecondaryAuthHeader = "X-Secondary-Authorization"
	MaxBodyBytes        = 256 * 1024
)

// Allows reports whether the request is one of the supported approval routes.
func Allows(r *http.Request) bool {
	// Accept literal paths only, without aliases from percent-encoding.
	if r.URL.EscapedPath() != r.URL.Path {
		return false
	}
	switch r.URL.Path {
	case "/manage/requests", "/shell/requests", "/approvals/requests":
		return r.Method == http.MethodGet
	case "/manage/enable", "/manage/reject", "/manage/disable",
		"/shell/enable", "/shell/reject", "/shell/disable",
		"/approvals/enable", "/approvals/reject", "/approvals/disable":
		return r.Method == http.MethodPost
	default:
		return false
	}
}
