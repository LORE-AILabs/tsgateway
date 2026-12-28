//go:build !windows

package shell

import (
	"os"
	"syscall"

	"github.com/LORE-AILabs/tsgateway/internal/config"
)

func openTransferRoot(_ Backend, cfg config.ShellConfig, protectedStateDir string) (transferRoot, error) {
	return openLocalTransferRoot(cfg.WorkingDir, protectedStateDir)
}

func moveCommittedFile(src, dst string, overwrite bool) error {
	if !overwrite {
		if err := os.Link(src, dst); err != nil {
			return err
		}
		return os.Remove(src)
	}
	return os.Rename(src, dst)
}

func singleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}
