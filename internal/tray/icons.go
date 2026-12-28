package tray

import "github.com/LORE-AILabs/tsgateway/internal/gateway"

type iconSet struct {
	cyan, amber, red, gray uintptr
}

// Use the same priority for concurrent gate states. A retrying stop can
// report a LastStopError while it settles, even without a backend failure.
func (s iconSet) forSnapshot(snap gateway.Snapshot) uintptr {
	sh := snap.Shell
	switch {
	case snap.StorageFailure != "" || sh != nil && (sh.LoadError != "" || sh.BackendFailed || sh.WorkDir.Failure != nil):
		return s.red
	case snap.PendingManageRequest != nil || sh != nil && (sh.StartingCount > 0 || sh.PendingRequest != nil || sh.UnconfirmedStopCount > 0 || sh.TerminationRetrying || !sh.Enabled && sh.ActiveTransfers > 0):
		return s.amber
	case snap.RemoteConfigEnabled || sh != nil && sh.Enabled:
		return s.cyan
	default:
		return s.gray
	}
}
