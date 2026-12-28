package sysinfo

import "runtime"

// Info captures host OS and GPU driver metadata for benchmark reproducibility.
type Info struct {
	OS                     string  `json:"os"`
	Arch                   string  `json:"arch"`
	RAMBytes               *uint64 `json:"ram_bytes"`
	AdrenalinDriverVersion *string `json:"adrenalin_driver_version"`
}

// Collect returns host hardware/OS info without spawning external commands.
func Collect() Info {
	return Info{
		OS:                     osVersionString(),
		Arch:                   runtime.GOARCH,
		RAMBytes:               installedRAM(),
		AdrenalinDriverVersion: adrenalinVersion(),
	}
}
