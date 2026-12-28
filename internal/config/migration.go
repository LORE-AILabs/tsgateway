package config

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

const LegacyAppName = "TailscaleGateway"

// MigrateState publishes a complete private copy before any logs or tokens
// can create the new state directory. Explicit state paths are never migrated.
func (p Paths) MigrateState() error {
	if os.Getenv("TAILSCALE_GATEWAY_STATE") != "" || filepath.Base(p.StateDir) != AppName {
		return nil
	}
	if _, err := os.Lstat(p.StateDir); !os.IsNotExist(err) {
		return err
	}
	parent := filepath.Dir(p.StateDir)
	old := filepath.Join(parent, LegacyAppName)
	if _, err := os.Lstat(old); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	stage, err := os.MkdirTemp(parent, ".tsgateway-migration-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	err = filepath.WalkDir(old, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		link, err := fsutil.IsLinkOrJunction(path)
		if err != nil {
			return err
		}
		if link || (path == old && !entry.IsDir()) {
			return &os.PathError{Op: "migrate state", Path: path, Err: os.ErrInvalid}
		}
		rel, err := filepath.Rel(old, path)
		if err != nil {
			return err
		}
		dest := filepath.Join(stage, rel)
		if entry.IsDir() {
			if err := fsutil.VerifyPrivateDir(path); err != nil {
				return err
			}
			return fsutil.EnsurePrivateDir(dest)
		}
		if !entry.Type().IsRegular() {
			return &os.PathError{Op: "migrate state", Path: path, Err: os.ErrInvalid}
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		out, err := fsutil.OpenPrivateFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, src)
		return errors.Join(err, out.Close())
	})
	if err != nil {
		return err
	}
	return os.Rename(stage, p.StateDir)
}
