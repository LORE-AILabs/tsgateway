//go:build windows

package autostart

import (
	"errors"
	"fmt"
	"os"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"golang.org/x/sys/windows/registry"
)

const runSubKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func Command() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`"%s"`, exe), nil
}

func Enabled() bool {
	want, err := Command()
	if err != nil {
		return false
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, runSubKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	return pointsHere(key, config.AppName, want) || pointsHere(key, config.LegacyAppName, want)
}

func pointsHere(key registry.Key, name, want string) bool {
	got, typ, err := key.GetStringValue(name)
	return err == nil && typ == registry.SZ && matchesCommand(got, want)
}

// Migrate only transfers an existing opt-in for this exact executable.
func Migrate() error {
	key, err := registry.OpenKey(registry.CURRENT_USER, runSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()
	want, err := Command()
	if err != nil || !pointsHere(key, config.LegacyAppName, want) {
		return err
	}
	if _, _, err := key.GetStringValue(config.AppName); !errors.Is(err, registry.ErrNotExist) && !pointsHere(key, config.AppName, want) {
		return errors.New("another tsgateway Run entry already exists")
	}
	return update(key, want, true)
}

func Set(enable bool) error {
	want, err := Command()
	if err != nil {
		return err
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, runSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return update(key, want, enable)
}

func update(key registry.Key, want string, enable bool) error {
	if enable {
		if err := key.SetStringValue(config.AppName, want); err != nil {
			return err
		}
	} else if pointsHere(key, config.AppName, want) {
		if err := key.DeleteValue(config.AppName); err != nil {
			return err
		}
	}
	if pointsHere(key, config.LegacyAppName, want) {
		return key.DeleteValue(config.LegacyAppName)
	}
	return nil
}

func Supported() bool { return true }
