package gateway

import (
	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

// initializeGates runs exactly once, before the manager is published to any
// listener. No pending request can be resolved by a startup preference.
func (m *Manager) initializeGates(selfRestart bool) {
	settings, err := config.LoadStartupSettings(m.paths.StartupFile)
	if err != nil {
		m.audit.Record(audit.Event{Kind:"config", Action:"startup_settings_load_failed", Detail:err.Error()})
	}
	if settings.AutoEnableManage {
		err := m.cfg.Validate()
		if err == nil {
			err = m.toggleManage(true, approvalStartup)
		}
		m.recordStartup("manage", err)
	}
	// Neither remote restart route can grant fresh shell approval.
	if settings.AutoEnableShell && !selfRestart {
		_, err := m.toggleShell(true, approvalStartup)
		m.recordStartup("shell", err)
		if err == nil {
			return
		}
	}
	// Retain normal startup diagnostics when disabled or verification failed.
	m.shellRunner.VerifyWorkDirAtStartup()
}

func (m *Manager) recordStartup(service string, err error) {
	ev := audit.Event{Kind:"lifecycle", Service:service, Action:approvalStartup, ApprovalSource:approvalStartup}
	if err != nil {
		ev.Action = "startup_auto_enable_failed"
		ev.Detail = err.Error()
	}
	m.audit.Record(ev)
}
