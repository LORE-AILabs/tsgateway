package tray

import (
	"fmt"

	"github.com/LORE-AILabs/tsgateway/internal/gateway"
	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

// Callbacks wires tray UI user actions to the running gateway and admin server.
type Callbacks struct {
	Manager      *gateway.Manager
	OpenAdminURL func() (string, error)
	OnShutdown   func()
	LogDir       string
}

// App controls the OS system tray lifecycle.
type App interface {
	Run() error
	Refresh()
	Notify(title, msg string)
	Stop()
}

func shellStopMessage(gates string, res shell.KillAllResult) string {
	if !res.AllTerminated {
		return fmt.Sprintf("⚠ %s ゲートを閉鎖しました。停止未確認のジョブ %d 件、ファイル転送 %d 件。", gates, len(res.RemainingJobIDs), res.RemainingTransfers)
	}
	return fmt.Sprintf("%s ゲートを閉鎖し、停止を確認しました（実行中%d・常駐%d）。", gates, res.ConfirmedExecs, res.ConfirmedBg)
}
