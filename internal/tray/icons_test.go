package tray

import (
	"testing"

	"github.com/LORE-AILabs/tsgateway/internal/gateway"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

func TestTrayIconPriority(t *testing.T) {
	icons := iconSet{gray: 1, cyan: 2, amber: 3, red: 4}
	pending := &gateway.ApprovalRequest{}
	for _, tc := range []struct {
		name string
		snap gateway.Snapshot
		want uintptr
	}{
		{"stopped", gateway.Snapshot{}, icons.gray},
		{"configured but off", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{Configured: true}}, icons.gray},
		{"manage", gateway.Snapshot{RemoteConfigEnabled: true}, icons.cyan},
		{"shell", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{Enabled: true, BackgroundCount: 1}}, icons.cyan},
		{"starting", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{Enabled: true, StartingCount: 1}}, icons.amber},
		{"manage pending", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{Enabled: true}, PendingManageRequest: pending}, icons.amber},
		{"shell pending", gateway.Snapshot{RemoteConfigEnabled: true, Shell: &gateway.ShellRuntimeStatus{PendingRequest: pending}}, icons.amber},
		{"transfer stopping", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{ActiveTransfers: 1}}, icons.amber},
		{"transfer active", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{Enabled: true, ActiveTransfers: 1}}, icons.cyan},
		{"stopping", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{UnconfirmedStopCount: 1, LastStopError: "settling"}}, icons.amber},
		{"config", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{LoadError: "load failed"}}, icons.red},
		{"backend", gateway.Snapshot{Shell: &gateway.ShellRuntimeStatus{BackendFailed: true, Enabled: true}}, icons.red},
		{"storage", gateway.Snapshot{StorageFailure: "write failed"}, icons.red},
		{"workdir", gateway.Snapshot{PendingManageRequest: pending, Shell: &gateway.ShellRuntimeStatus{WorkDir: shell.WorkDirStatus{Failure: &shell.WorkDirFailure{}}}}, icons.red},
	} {
		if got := icons.forSnapshot(tc.snap); got != tc.want {
			t.Errorf("%s: got icon %d, want %d", tc.name, got, tc.want)
		}
	}
}
