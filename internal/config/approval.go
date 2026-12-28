package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const LegacyServePort = 8443

type VerifiedApprover struct {
	Scope         string `json:"scope"`
	TailscaleUser string `json:"tailscale_user"`
	StableNodeID  string `json:"stable_node_id"`
}

type LegacyApprovalMode string

const (
	LegacyApprovalAllow        LegacyApprovalMode = "allow"
	LegacyApprovalVerifiedOnly LegacyApprovalMode = "verified_only"
)

func (m *LegacyApprovalMode) UnmarshalJSON(data []byte) error {
	var mode string
	if err := json.Unmarshal(data, &mode); err != nil {
		return err
	}
	switch LegacyApprovalMode(mode) {
	case LegacyApprovalAllow, LegacyApprovalVerifiedOnly:
		*m = LegacyApprovalMode(mode)
		return nil
	default:
		return errors.New("legacy approval mode must be allow or verified_only")
	}
}

type LegacyApprovalConfig struct {
	Manage LegacyApprovalMode `json:"manage,omitempty"`
	Shell  LegacyApprovalMode `json:"shell,omitempty"`
}

// LegacyApprovalRetired evaluates the startup policy at request time so an
// overlap window can expire without restarting the gateway.
func (c GatewayConfig) LegacyApprovalRetired(service string, now time.Time) bool {
	if c.LegacyApprovalUntil != nil && !now.Before(*c.LegacyApprovalUntil) {
		return true
	}
	modes := c.Security.LegacyApproval
	switch service {
	case "manage":
		return modes.Manage == LegacyApprovalVerifiedOnly
	case "shell":
		return modes.Shell == LegacyApprovalVerifiedOnly
	default:
		return false
	}
}

type ApprovalAttestedConfig struct {
	Enabled      bool   `json:"enabled"`
	Port         int    `json:"port"`
	CertFile     string `json:"cert_file"`
	KeyFile      string `json:"key_file"`
	ClientCAFile string `json:"client_ca_file"`
}

type ApprovalIngressConfig struct {
	Enabled        bool   `json:"enabled"`
	Hostname       string `json:"hostname"`
	StateDir       string `json:"state_dir"`
	AuthKeyFile    string `json:"auth_key_file"`
	ListenAddr     string `json:"listen_addr"`
	GatewayURL     string `json:"gateway_url"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	GatewayCAFile  string `json:"gateway_ca_file"`
}

// Validate returns the fixed relay destination. It is called only in ingress mode.
func (c ApprovalIngressConfig) Validate() (*url.URL, error) {
	if !c.Enabled {
		return nil, errors.New("approval_ingress.enabled must be true to run approval-ingress")
	}
	if strings.TrimSpace(c.Hostname) == "" || strings.TrimSpace(c.StateDir) == "" || strings.TrimSpace(c.AuthKeyFile) == "" {
		return nil, errors.New("approval_ingress requires hostname, state_dir and auth_key_file")
	}
	if strings.TrimSpace(c.ClientCertFile) == "" || strings.TrimSpace(c.ClientKeyFile) == "" || strings.TrimSpace(c.GatewayCAFile) == "" {
		return nil, errors.New("approval_ingress requires client_cert_file, client_key_file and gateway_ca_file")
	}
	host, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil || !validApprovalPort(port) {
		return nil, errors.New("approval_ingress.listen_addr must specify a valid TCP port (for example :443)")
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, errors.New("approval_ingress.listen_addr host must be a Tailscale IP or empty")
		}
	}
	u, err := url.Parse(c.GatewayURL)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || !validApprovalPort(u.Port()) ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(c.GatewayURL, "#") ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, errors.New("approval_ingress.gateway_url must be https://127.0.0.1:<attested port>")
	}
	return u, nil
}

func validApprovalPort(port string) bool {
	value, err := strconv.ParseUint(port, 10, 16)
	return err == nil && value > 0
}

func (c *GatewayConfig) validateApproval() error {
	seen := make(map[VerifiedApprover]struct{})
	for i := range c.Security.VerifiedApprovers {
		entry := &c.Security.VerifiedApprovers[i]
		if entry.Scope != "approve:manage" && entry.Scope != "approve:shell" {
			return fmt.Errorf("security.verified_approvers[%d].scope must be approve:manage or approve:shell", i)
		}
		entry.TailscaleUser = strings.ToLower(strings.TrimSpace(entry.TailscaleUser))
		if entry.TailscaleUser == "" || strings.TrimSpace(entry.StableNodeID) == "" {
			return fmt.Errorf("security.verified_approvers[%d] requires tailscale_user and stable_node_id", i)
		}
		if _, ok := seen[*entry]; ok {
			return fmt.Errorf("security.verified_approvers[%d] duplicates an enrolled scope, user and node", i)
		}
		seen[*entry] = struct{}{}
	}
	modes := []LegacyApprovalMode{"", LegacyApprovalAllow, LegacyApprovalVerifiedOnly}
	if !slices.Contains(modes, c.Security.LegacyApproval.Manage) || !slices.Contains(modes, c.Security.LegacyApproval.Shell) {
		return errors.New("security.legacy_approval modes must be allow or verified_only")
	}
	a := c.ApprovalAttestedListener
	if !a.Enabled {
		return nil
	}
	if strings.TrimSpace(a.CertFile) == "" || strings.TrimSpace(a.KeyFile) == "" || strings.TrimSpace(a.ClientCAFile) == "" {
		return errors.New("approval_attested_listener requires cert_file, key_file and client_ca_file")
	}
	if a.Port < 1 || a.Port > 65535 || a.Port == c.Port || a.Port == LegacyServePort {
		return fmt.Errorf("approval_attested_listener.port invalid or conflicts with a reserved port (%d)", a.Port)
	}
	return nil
}
