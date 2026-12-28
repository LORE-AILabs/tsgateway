package config

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

// StartupSettings is private owner state, separate from gateway.json and shell.json.
type StartupSettings struct {
	AutoEnableShell bool `json:"auto_enable_shell"`
	AutoEnableManage bool `json:"auto_enable_manage"`
}

func ParseStartupSettings(data []byte) (StartupSettings, error) {
	var fields map[string]*bool
	if err := DecodeStrictJSON(data, &fields); err != nil {
		return StartupSettings{}, err
	}
	var settings StartupSettings
	for key, value := range fields {
		if value == nil {
			return StartupSettings{}, errors.New("expected a boolean startup setting")
		}
		switch key {
		case "auto_enable_shell":
			settings.AutoEnableShell = *value
		case "auto_enable_manage":
			settings.AutoEnableManage = *value
		default:
			return StartupSettings{}, errors.New("unknown startup setting")
		}
	}
	if fields == nil {
		return StartupSettings{}, errors.New("expected a startup settings object")
	}
	return settings, nil
}

func LoadStartupSettings(path string) (StartupSettings, error) {
	data, err := fsutil.ReadPrivateFile(path)
	if os.IsNotExist(err) {
		return StartupSettings{}, nil
	}
	if err != nil {
		return StartupSettings{}, err
	}
	return ParseStartupSettings(data)
}

func SaveStartupSettings(path string, settings StartupSettings) error {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(data, '\n'), true)
}
