# v0.8.1 PowerShell working-directory fix

On v0.8.0, Windows gave the child the verified `GLOBALROOT` current directory. PowerShell's filesystem provider could not resolve that spelling and fell back to the PowerShell installation directory. The gateway now passes a verified absolute DOS path such as `D:\work` as `lpCurrentDirectory` for every `/shell` launch.

## Path verification

- The existing M6 guard still pins the enrolled volume and directory identity, walks each component relative to held handles, rejects reparse points, checks containment in normalized GUID form, and reopens the internal NT path under the dedicated token to verify `FileIdInfo`.
- At launch, `GetFinalPathNameByHandleW` with `FILE_NAME_NORMALIZED | VOLUME_NAME_DOS` reads the DOS path from the same held leaf. The gateway accepts only the extended drive-letter form and strips its `\\?\` prefix to obtain the ordinary Win32 spelling. It requires an exact match of the normalized suffix components, including the long names and canonical case supplied by Windows. This comparison rejects prefix siblings and paths that still contain unresolved aliases. [Microsoft GetFinalPathNameByHandleW documentation](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew)
- `GetVolumeNameForVolumeMountPointW` must return the verified GUID, and `GetVolumePathNamesForVolumeNameW` must list the drive root as a mount of that volume. `QueryDosDeviceW` checks that the current drive target is the already-verified NT volume in the gateway and during dedicated-token verification. The gateway also opens the ordinary DOS spelling under the dedicated token and compares its `FileIdInfo` and normalized GUID path with the held leaf. This binds the drive and suffix independently to the verified directory. Launch takes its path exclusively from the verified handle. Any mismatch or unresolvable form returns `shell_workdir_unavailable`. [Microsoft mount-point GUID documentation](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumenameforvolumemountpointw), [Microsoft volume mount paths documentation](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamesforvolumenamew), [Microsoft QueryDosDeviceW documentation](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-querydosdevicew)

Held handles deny delete sharing through process creation and Job Object assignment, which blocks rename and delete. A principal with suitable directory permissions can still redirect the DOS pathname by mutating a component in place between verification and creation. This is the same class of residual risk accepted by M6 in `report` mode. In `enforce` mode it can still apply to writable ancestors above the configured root.

## Verification

Tests used Go 1.27.4 with writable temporary build and cache directories.

| Command | Result |
| --- | --- |
| `go build ./...` and `go vet ./...` | Passed on Linux. |
| `GOOS=windows go build ./...` and `GOOS=windows go vet ./...` | Passed. |
| `GOOS=windows go test -c ./internal/shell` | Compiled and linked the Windows shell test binary. |
| `go test -count=1 ./...` | The shell suite and new equivalence tests passed. The five failures below matched unmodified `main` (`d6e5b06`). |
| `go test -race -count=1 ./internal/shell/... ./internal/fsutil/... ./internal/gateway/...` | Shell and fsutil passed. Gateway reproduced the two Gateway socket errors below on unmodified `main`. |
| Focused gateway race tests | Passed `TestShellDisableKeepsStatusAndAdmissionInSync`, `TestShellConcurrentBackgroundSubmissions`, and `TestShellExecAuditFailureReturnsJob`. |

The full suite reported these exact socket errors on both revisions.

| Package | Test | Error |
| --- | --- | --- |
| `internal/comfyui` | `TestClientObjectInfoAndMangaPageHTTP` | `listen tcp6 [::1]:0: socket: operation not permitted` |
| `internal/gateway` | `TestManageIPhoneApprovalFlowAndIsolation` | `listen tcp4 127.0.0.1:0: socket: operation not permitted` |
| `internal/gateway` | `TestGatewayLifecycleSafetyScopedTokensAndExperiments` | `listen tcp6 [::1]:0: socket: operation not permitted` |
| `internal/netprobe` | `TestClassifyPortsDetectsLoopbackVsWildcard` | `listen tcp4 127.0.0.1:0: socket: operation not permitted` |
| `internal/proxy` | `TestOpenAIModernToolsSSE5xxNonQuarantineAndGetBypass` | `listen tcp6 [::1]:0: socket: operation not permitted` |

## Windows acceptance after deployment

1. Use `/shell/exec` with the enrolled `D:\work` root. Verify that `(Get-Location).Path` reports `D:\work` and that a write to a relative filename creates the file in `D:\work`.
2. Repeat the v0.8.0 rename-hold check while a test job is active. Windows must still block the rename of its working directory.
3. Submit an escaping `working_dir` override. Verify HTTP `400 invalid_working_dir`.

The Windows test binary was cross-compiled. Runtime acceptance requires the deployed Windows machine.
