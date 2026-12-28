package config

import (
	"os"
	"path/filepath"
	"runtime"
)

const AppName = "tsgateway"

// Paths holds all resolved runtime directories and files.
type Paths struct {
	RootDir             string
	StateDir            string
	ConfigFile          string
	StartupFile string
 ShellConfigFile     string
	ShellWorkDirPinFile string
	MasterTokenFile     string
	ScopedTokensFile    string
	AuditLogFile        string
	AppLogFile          string
	ShellTranscriptDir  string
}

// ResolvePaths determines portable RootDir (next to the .exe) and user StateDir (%LOCALAPPDATA%\tsgateway).
func ResolvePaths() Paths {
	exe, _ := os.Executable()
	return resolvePaths(exe)
}

func resolvePaths(exe string) Paths {
	return BuildPaths(resolveRootDir(exe), resolveStateDir())
}

// BuildPaths constructs a Paths struct from explicit root and state directories (useful in tests).
func BuildPaths(root, state string) Paths {
	return Paths{
		RootDir:             root,
		StateDir:            state,
		ConfigFile:          filepath.Join(root, "config", "gateway.json"),
		StartupFile: filepath.Join(state, "startup.json"),
 ShellConfigFile:     filepath.Join(state, "shell.json"),
		ShellWorkDirPinFile: filepath.Join(state, "shell-workdir.json"),
		MasterTokenFile:     filepath.Join(state, "token"),
		ScopedTokensFile:    filepath.Join(state, "tokens.json"),
		AuditLogFile:        filepath.Join(state, "audit.jsonl"),
		AppLogFile:          filepath.Join(state, "gateway.log"),
		ShellTranscriptDir:  filepath.Join(state, "shell-transcripts"),
	}
}

func resolveRootDir(exe string) string {
	if env := os.Getenv("TAILSCALE_GATEWAY_ROOT"); env != "" {
		if abs, err := filepath.Abs(env); err == nil {
			return abs
		}
		return env
	}
	if exe != "" {
		exeDir := filepath.Dir(exe)
		if hasProjectMarker(exeDir) {
			return exeDir
		}
		// Support running from dist\tsgateway.exe inside the repo.
		parent := filepath.Dir(exeDir)
		if hasProjectMarker(parent) {
			return parent
		}
		if runtime.GOOS == "windows" {
			return exeDir
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

func hasProjectMarker(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "config", "gateway.json")); err == nil {
		return true
	}
	return false
}

func resolveStateDir() string {
	if env := os.Getenv("TAILSCALE_GATEWAY_STATE"); env != "" {
		return env
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return filepath.Join(local, AppName)
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, AppName)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state", AppName)
	}
	return filepath.Join(".", ".state")
}
