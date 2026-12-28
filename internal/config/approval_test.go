package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadApprovalConfig(t *testing.T) {
	const enrollment = `{"scope":"approve:manage","tailscale_user":" Alice@Example.COM ","stable_node_id":"nPhone"}`
	const listener = `{"enabled":true,"port":%d,"cert_file":"server.crt","key_file":"server.key","client_ca_file":"ca.crt"}`
	tests := []struct{ name, json, wantErr string }{
		{"valid", `{"security":{"verified_approvers":[` + enrollment + `],"legacy_approval":{"manage":"verified_only"}},"legacy_approval_until":"2030-12-01T00:00:00Z"}`, ""},
		{"bad_scope", `{"security":{"verified_approvers":[` + strings.Replace(enrollment, "approve:manage", "provision", 1) + `]}}`, ".scope"},
		{"blank_node", `{"security":{"verified_approvers":[` + strings.Replace(enrollment, "nPhone", " ", 1) + `]}}`, "stable_node_id"},
		{"duplicate", `{"security":{"verified_approvers":[` + enrollment + `,` + strings.Replace(enrollment, " Alice@Example.COM ", "alice@example.com", 1) + `]}}`, "duplicates"},
		{"bad_mode", `{"security":{"legacy_approval":{"shell":""}}}`, "approval mode"},
		{"bad_deadline", `{"legacy_approval_until":"2030-11-30"}`, "cannot parse"},
		{"missing_tls_file_paths", `{"approval_attested_listener":{"enabled":true,"port":18790,"cert_file":"server.crt","key_file":"server.key"}}`, "client_ca_file"},
		{"main_collision", fmt.Sprintf(`{"approval_attested_listener":`+listener+`}`, 18789), "reserved port"},
		{"serve_collision", fmt.Sprintf(`{"approval_attested_listener":`+listener+`}`, 8443), "reserved port"},
		{"valid_listener", fmt.Sprintf(`{"approval_attested_listener":`+listener+`}`, 18790), ""},
		{"optional_ingress", `{"approval_ingress":{"enabled":true}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gateway.json")
			if err := os.WriteFile(path, []byte(tt.json), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadGatewayConfig(path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("wanted error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.name != "valid" {
				return
			}
			if got := cfg.Security.VerifiedApprovers[0]; got.TailscaleUser != "alice@example.com" || got.StableNodeID != "nPhone" {
				t.Fatalf("unexpected normalization: %+v", got)
			}
			before := cfg.LegacyApprovalUntil.Add(-time.Second)
			if !cfg.LegacyApprovalRetired("manage", before) || cfg.LegacyApprovalRetired("shell", before) ||
				!cfg.LegacyApprovalRetired("shell", *cfg.LegacyApprovalUntil) {
				t.Fatal("incorrect effective legacy mode around deadline")
			}
		})
	}
}

func TestValidateApprovalIngress(t *testing.T) {
	if _, err := (ApprovalIngressConfig{}).Validate(); err == nil {
		t.Fatal("disabled ingress passed")
	}
	valid := ApprovalIngressConfig{
		Enabled: true, Hostname: "approval", StateDir: "tsnet", AuthKeyFile: "authkey", ListenAddr: ":443",
		ClientCertFile: "client.crt", ClientKeyFile: "client.key", GatewayCAFile: "ca.crt",
	}
	for _, u := range []string{"https://localhost:18790", "http://127.0.0.1:18790", "https://127.0.0.1:65536", "https://127.0.0.1:18790/other", "https://token@127.0.0.1:18790", "https://127.0.0.1:18790?x=y"} {
		valid.GatewayURL = u
		if _, err := valid.Validate(); err == nil {
			t.Errorf("invalid destination %q passed", u)
		}
	}
	valid.GatewayURL = "https://127.0.0.1:18790"
	if _, err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	valid.ClientKeyFile = " "
	if _, err := valid.Validate(); err == nil {
		t.Fatal("missing private TLS key passed")
	}
}
