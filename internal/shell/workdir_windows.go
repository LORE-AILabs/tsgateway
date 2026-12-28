//go:build windows

package shell

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"golang.org/x/sys/windows"
)

const (
	workDirAccess  = windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	workDirShare   = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	workDirFlags   = windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT
	volumeNameDOS  = 0 // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
	volumeNameGUID = 1 // FILE_NAME_NORMALIZED | VOLUME_NAME_GUID
	volumeNameNT   = 2 // FILE_NAME_NORMALIZED | VOLUME_NAME_NT
)

type workDirGuard struct {
	handles    []windows.Handle
	rootHandle windows.Handle
	root       heldDirectory
	leafHandle windows.Handle
	leaf       heldDirectory
	volumeNT   string
}

func (g *workDirGuard) close() {
	for i := len(g.handles) - 1; i >= 0; i-- {
		_ = windows.CloseHandle(g.handles[i])
	}
}

type heldDirectory struct {
	id    fileIdentity
	final finalWorkDir
}

func (b *winBackend) validateWorkDir(cfg config.ShellConfig, mode enrollmentMode, commit commitWorkDirPin) (WorkDirStatus, *workDirError) {
	_, token := verifiedShellUser(cfg)
	if token == 0 {
		return WorkDirStatus{Policy: cfg.EffectiveWorkDirPolicy(), Root: cfg.WorkingDir},
			rejectWorkDir("logon", "dedicated_user_verification_failed", unavailableWorkDir, true, nil)
	}
	defer token.Close()
	guard, status, failure := b.guardWorkDir(cfg, "", windows.Token(token), mode, commit)
	if guard != nil {
		guard.close()
	}
	return status, failure
}

func (b *winBackend) guardWorkDir(cfg config.ShellConfig, relative string, token windows.Token, mode enrollmentMode, commit commitWorkDirPin) (*workDirGuard, WorkDirStatus, *workDirError) {
	status := WorkDirStatus{Policy: cfg.EffectiveWorkDirPolicy(), Root: cfg.WorkingDir}
	drive, rootParts, err := parseConfiguredWorkDir(cfg.WorkingDir)
	if err != nil {
		return nil, status, rejectWorkDir("root_path", "invalid_configured_path", unavailableWorkDir, true, nil)
	}
	subParts, err := splitWorkDir(relative)
	if err != nil {
		return nil, status, rejectWorkDir("request_path", "invalid_component", invalidWorkDir, false, nil)
	}
	b.pinMu.Lock()
	defer b.pinMu.Unlock()
	if (mode == enrollMissing || mode == previewEnrollment) && b.enrolled {
		mode = verifyPin
	}
	var pinned workDirPin
	var pinErr error
	pinned, pinErr = b.readWorkDirPin()
	if mode == replacePin {
		if errors.Is(pinErr, os.ErrNotExist) && !b.enrolled {
			return nil, status, rejectWorkDir("enrollment", "first_enable_required", unavailableWorkDir, false, nil)
		}
		pinned = workDirPin{}
	} else if pinErr == nil {
		b.enrolled = true
	}
	generation := workDirGeneration(cfg)
	guard := &workDirGuard{}
	var root, leaf heldDirectory
	var verificationPath string
	var owner string
	var rootPolicyFailed bool
	var processToken windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE, &processToken); err != nil {
		return nil, status, rejectWorkDir("token", "owner_token_unavailable", unavailableWorkDir, true, err)
	}
	defer processToken.Close()
	failure := asWorkDirToken(processToken, func(operator string) *workDirError {
		volume, volumeHandle, device, failure := guard.openVolume(drive, pinned.VolumeGUID)
		if failure != nil {
			return failure
		}
		status.VolumeGUID = volume.final.guid
		inspect := func(handle windows.Handle, inScope bool, directory string) (string, bool) {
			if status.Policy == config.WorkDirEnforce && !inScope {
				return "", false
			}
			acl, aclErr := readWorkDirACL(handle)
			if aclErr != nil {
				f := rejectWorkDir("acl", "descriptor_unavailable", unavailableWorkDir, inScope, aclErr)
				status.Findings = append(status.Findings, WorkDirFinding{Directory: directory, InScope: inScope, Reason: f.reason, OSCode: f.osCode})
				return acl.owner, status.Policy == config.WorkDirEnforce
			}
			findings, blocked := evaluateWorkDirACL(status.Policy, inScope, operator, acl)
			for _, finding := range findings {
				finding.Directory = directory
				status.Findings = append(status.Findings, finding)
			}
			return acl.owner, blocked
		}
		inspect(volumeHandle, false, drive)
		parent, parentHandle := volume, volumeHandle
		next := func(name string, isRootChain bool) *workDirError {
			handle, err := openRelativeWorkDir(parentHandle, name)
			if err != nil {
				code := unavailableWorkDir
				if !isRootChain && (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) ||
					errors.Is(err, windows.ERROR_DIRECTORY) || errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_NAME)) {
					code = invalidWorkDir
				}
				return rejectWorkDir("component_open", "directory_open_failed", code, isRootChain, err)
			}
			guard.handles = append(guard.handles, handle)
			child, failure := readHeldDirectory(handle, isRootChain)
			if failure != nil {
				return failure
			}
			if child.id.VolumeSerial != volume.id.VolumeSerial || !parent.final.contains(child.final) ||
				len(child.final.parts) != len(parent.final.parts)+1 {
				return rejectWorkDir("component_path", "canonical_parent_mismatch", unavailableWorkDir, isRootChain, nil)
			}
			parent, parentHandle = child, handle
			return nil
		}
		for i, name := range rootParts {
			if failure := next(name, true); failure != nil {
				return failure
			}
			isRoot := i == len(rootParts)-1
			owner, rootPolicyFailed = inspect(parentHandle, isRoot, drive+strings.Join(parent.final.parts, `\`))
		}
		root = parent
		guard.rootHandle, guard.root = parentHandle, root
		if mode != replacePin && pinErr == nil {
			var failure *workDirError
			status.Enrolled, failure = checkEnrollment(verifyPin,
				workDirPin{VolumeGUID: root.final.guid, Identity: root.id, Generation: generation},
				func() (workDirPin, error) { return pinned, nil }, nil)
			if failure != nil {
				return failure
			}
		}
		if mode != replacePin && (mode == verifyPin || !errors.Is(pinErr, os.ErrNotExist)) && pinErr != nil {
			_, failure := checkEnrollment(verifyPin, workDirPin{}, func() (workDirPin, error) { return pinned, pinErr }, nil)
			return failure
		}
		if rootPolicyFailed {
			return rejectWorkDir("root_acl", "acl_policy_failed", unavailableWorkDir, true, nil)
		}
		for _, name := range subParts {
			if failure := next(name, false); failure != nil {
				return failure
			}
			if _, blocked := inspect(parentHandle, true, drive+strings.Join(parent.final.parts, `\`)); blocked {
				return rejectWorkDir("subpath_acl", "acl_policy_failed", invalidWorkDir, false, nil)
			}
		}
		leaf = parent
		if !root.final.contains(leaf.final) {
			return rejectWorkDir("leaf_path", "outside_enrolled_root", unavailableWorkDir, false, nil)
		}
		ntPath, err := finalHandlePath(parentHandle, volumeNameNT)
		if err != nil {
			return rejectWorkDir("leaf_path", "nt_path_unavailable", unavailableWorkDir, len(subParts) == 0, err)
		}
		verificationPath, err = checkedNTWorkDirPath(device, ntPath, leaf.final)
		if err != nil {
			return rejectWorkDir("leaf_path", "unsupported_launch_path", unavailableWorkDir, len(subParts) == 0, nil)
		}
		guard.leafHandle, guard.leaf, guard.volumeNT = parentHandle, leaf, device
		return nil
	})
	if failure == nil {
		failure = asWorkDirToken(token, func(_ string) *workDirError {
			handle, err := openNamedWorkDir(verificationPath, workDirAccess)
			if err != nil {
				if len(subParts) != 0 && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
					return rejectWorkDir("logon_leaf", "directory_access_denied", invalidWorkDir, false, err)
				}
				return rejectWorkDir("logon_leaf", "directory_open_failed", unavailableWorkDir, len(subParts) == 0, err)
			}
			guard.handles = append(guard.handles, handle)
			actual, failure := readHeldDirectory(handle, len(subParts) == 0)
			if failure != nil {
				return &workDirError{code: unavailableWorkDir, stage: "logon_leaf", reason: failure.reason, osCode: failure.osCode, root: len(subParts) == 0}
			}
			if actual.id != leaf.id || !leaf.final.contains(actual.final) || len(actual.final.parts) != len(leaf.final.parts) {
				return rejectWorkDir("logon_leaf", "leaf_identity_unverifiable", unavailableWorkDir, len(subParts) == 0, nil)
			}
			return nil
		})
	}
	if failure == nil && !status.Enrolled {
		status.Enrolled, failure = checkEnrollment(mode,
			workDirPin{VolumeGUID: root.final.guid, Identity: root.id, OwnerSID: owner, Generation: generation},
			func() (workDirPin, error) { return pinned, pinErr }, func(pin workDirPin) error {
				return commit(func() error { return b.writeWorkDirPin(pin) })
			})
		b.enrolled = b.enrolled || status.Enrolled
	}
	if failure != nil {
		guard.close()
		status.Failure = failure.failure()
		failure.diagnostics = &status
		return nil, status, failure
	}
	return guard, status, nil
}

func (g *workDirGuard) dosLaunchPath(token windows.Token, root bool) (string, *workDirError) {
	return g.dosPathFor(g.leafHandle, g.leaf, token, root)
}

func (g *workDirGuard) dosRootPath(token windows.Token) (string, *workDirError) {
	return g.dosPathFor(g.rootHandle, g.root, token, true)
}

func (g *workDirGuard) dosPathFor(handle windows.Handle, target heldDirectory, token windows.Token, root bool) (string, *workDirError) {
	fail := func(reason string, err error) *workDirError {
		return rejectWorkDir("leaf_path", reason, unavailableWorkDir, root, err)
	}
	finalDOS, err := finalHandlePath(handle, volumeNameDOS)
	if err != nil {
		return "", fail("dos_path_unavailable", err)
	}
	path, err := checkedDOSLaunchPath(finalDOS, target.final, func(drive string) (string, error) {
		return checkedDriveMount(drive, g.volumeNT)
	})
	if err != nil {
		return "", fail("unsupported_dos_launch_path", err)
	}
	// Check the exact Win32 spelling under the dedicated token as well. Its
	// drive-letter namespace may differ from the gateway's namespace.
	failure := asWorkDirToken(token, func(_ string) *workDirError {
		if err := verifyDOSDriveDevice(path[:2], g.volumeNT); err != nil {
			return fail("dos_drive_mapping_unverifiable", err)
		}
		opened, err := openNamedWorkDir(path, workDirAccess)
		if err != nil {
			return fail("dos_path_open_failed", err)
		}
		g.handles = append(g.handles, opened)
		actual, failure := readHeldDirectory(opened, root)
		if failure != nil {
			return &workDirError{code: unavailableWorkDir, stage: "leaf_path", reason: failure.reason, osCode: failure.osCode, root: root}
		}
		if actual.id != target.id || !target.final.contains(actual.final) || len(actual.final.parts) != len(target.final.parts) {
			return fail("dos_leaf_identity_unverifiable", nil)
		}
		return nil
	})
	if failure != nil {
		return "", failure
	}
	return path, nil
}

func checkedDriveMount(drive, volumeNT string) (string, error) {
	if err := verifyDOSDriveDevice(drive[:2], volumeNT); err != nil {
		return "", err
	}
	driveRoot, _ := windows.UTF16PtrFromString(drive)
	var mount [64]uint16
	if err := windows.GetVolumeNameForVolumeMountPoint(driveRoot, &mount[0], uint32(len(mount))); err != nil {
		return "", err
	}
	if err := verifyDriveMount(&mount[0], drive); err != nil {
		return "", err
	}
	return windows.UTF16ToString(mount[:]), nil
}

func verifyDOSDriveDevice(driveLetter, volumeNT string) error {
	name, _ := windows.UTF16PtrFromString(driveLetter)
	var targets [1024]uint16
	n, err := windows.QueryDosDevice(name, &targets[0], uint32(len(targets)))
	if err != nil {
		return err
	}
	// QueryDosDevice lists the effective target first. A per-session shadow
	// or a SUBST mapping can differ from the registered volume mount.
	if !strings.EqualFold(windows.UTF16ToString(targets[:n]), strings.TrimSuffix(volumeNT, `\`)) {
		return errors.New("DOS drive did not map directly to the verified NT volume")
	}
	return nil
}

func (b *winBackend) readWorkDirPin() (workDirPin, error) {
	var pin workDirPin
	raw, err := fsutil.ReadPrivateFile(b.pinPath)
	if err != nil {
		return pin, err
	}
	if err := config.ValidateStrictJSON(raw); err != nil {
		return pin, err
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		return pin, err
	}
	volume, err := parseFinalWorkDir(`\\?\Volume{` + pin.VolumeGUID + `}\`)
	if err != nil || volume.guid != pin.VolumeGUID || pin.Generation == "" || pin.Identity.FileID == ([16]byte{}) {
		return workDirPin{}, errors.New("invalid workdir pin")
	}
	return pin, nil
}

func (b *winBackend) writeWorkDirPin(pin workDirPin) error {
	if b.pinPath == "" {
		return errors.New("workdir pin path is not configured")
	}
	raw, err := json.MarshalIndent(pin, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(b.pinPath, append(raw, '\n'), true)
}

// A private impersonation token leaves the process token untouched and
// disables backup/restore privilege before using BACKUP_SEMANTICS.
func asWorkDirToken(source windows.Token, fn func(string) *workDirError) *workDirError {
	sid, revert, err := impersonateWorkDirUser(source)
	if err != nil {
		return err
	}
	defer revert()
	return fn(sid)
}

// The caller must defer revert on this goroutine before any user file I/O.
func impersonateWorkDirUser(source windows.Token) (string, func(), *workDirError) {
	var token windows.Token
	err := windows.DuplicateTokenEx(source, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE|windows.TOKEN_ADJUST_PRIVILEGES,
		nil, windows.SecurityImpersonation, windows.TokenImpersonation, &token)
	if err != nil {
		return "", nil, rejectWorkDir("token", "token_duplication_failed", unavailableWorkDir, true, err)
	}
	defer token.Close()
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		var luid windows.LUID
		ptr, _ := windows.UTF16PtrFromString(name)
		if err := windows.LookupPrivilegeValue(nil, ptr, &luid); err != nil {
			return "", nil, rejectWorkDir("token", "privilege_lookup_failed", unavailableWorkDir, true, err)
		}
		privileges := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid}}}
		if err := windows.AdjustTokenPrivileges(token, false, &privileges, 0, nil, nil); err != nil {
			return "", nil, rejectWorkDir("token", "privilege_disable_failed", unavailableWorkDir, true, err)
		}
	}
	user, err := token.GetTokenUser()
	if err != nil {
		return "", nil, rejectWorkDir("token", "token_user_unavailable", unavailableWorkDir, true, err)
	}
	runtime.LockOSThread()
	if err := windows.SetThreadToken(nil, token); err != nil {
		runtime.UnlockOSThread()
		return "", nil, rejectWorkDir("token", "impersonation_failed", unavailableWorkDir, true, err)
	}
	return user.User.Sid.String(), func() {
		if err := windows.RevertToSelf(); err != nil {
			log.Fatalf("fatal /shell workdir impersonation revert: %v", err)
		}
		runtime.UnlockOSThread()
	}, nil
}

func (g *workDirGuard) openVolume(drive, pinnedGUID string) (heldDirectory, windows.Handle, string, *workDirError) {
	fail := func(reason string, err error) (heldDirectory, windows.Handle, string, *workDirError) {
		return heldDirectory{}, 0, "", rejectWorkDir("volume", reason, unavailableWorkDir, true, err)
	}
	drivePtr, _ := windows.UTF16PtrFromString(drive)
	if windows.GetDriveType(drivePtr) != windows.DRIVE_FIXED {
		return fail("not_fixed_local_drive", nil)
	}
	var name [64]uint16
	if err := windows.GetVolumeNameForVolumeMountPoint(drivePtr, &name[0], uint32(len(name))); err != nil {
		return fail("mount_lookup_failed", err)
	}
	mount := windows.UTF16ToString(name[:])
	guid, err := parseFinalWorkDir(mount)
	if err != nil || len(guid.parts) != 0 {
		return fail("invalid_volume_guid", nil)
	}
	if pinnedGUID != "" && guid.guid != pinnedGUID {
		return fail("volume_guid_changed", nil)
	}
	if err := verifyDriveMount(&name[0], drive); err != nil {
		return fail("not_direct_mount", err)
	}
	driveHandle, err := openNamedWorkDir(drive, workDirAccess)
	if err != nil {
		return fail("drive_root_open_failed", err)
	}
	g.handles = append(g.handles, driveHandle)
	driveRoot, failure := readHeldDirectory(driveHandle, true)
	if failure != nil {
		return heldDirectory{}, 0, "", failure
	}
	handle, err := openNamedWorkDir(`\\?\GLOBALROOT\GLOBAL??\Volume{`+guid.guid+`}\`, workDirAccess|windows.READ_CONTROL)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		handle, err = openNamedWorkDir(`\\?\GLOBALROOT\GLOBAL??\Volume{`+guid.guid+`}\`, workDirAccess)
	}
	if err != nil {
		return fail("physical_root_open_failed", err)
	}
	g.handles = append(g.handles, handle)
	root, failure := readHeldDirectory(handle, true)
	if failure != nil {
		return heldDirectory{}, 0, "", failure
	}
	if driveRoot.id != root.id || root.final.guid != guid.guid || len(root.final.parts) != 0 ||
		driveRoot.final.guid != guid.guid || len(driveRoot.final.parts) != 0 {
		return fail("mount_identity_mismatch", nil)
	}
	var fsName [32]uint16
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &fsName[0], uint32(len(fsName))); err != nil {
		return fail("filesystem_unavailable", err)
	}
	if windows.UTF16ToString(fsName[:]) != "NTFS" {
		return fail("unsupported_filesystem", nil)
	}
	device, err := finalHandlePath(handle, volumeNameNT)
	if err != nil {
		return fail("nt_path_unavailable", err)
	}
	return root, handle, device, nil
}

func verifyDriveMount(volumeName *uint16, drive string) error {
	buf := make([]uint16, 256)
	for {
		var required uint32
		err := windows.GetVolumePathNamesForVolumeName(volumeName, &buf[0], uint32(len(buf)), &required)
		if errors.Is(err, windows.ERROR_MORE_DATA) && required > uint32(len(buf)) && required <= 1<<20 {
			buf = make([]uint16, required)
			continue
		}
		if err != nil {
			return err
		}
		for start, end := 0, 0; end < len(buf); end++ {
			if buf[end] == 0 {
				if end == start {
					break
				}
				if strings.EqualFold(windows.UTF16ToString(buf[start:end]), drive) {
					return nil
				}
				start = end + 1
			}
		}
		return errors.New("drive letter is absent from the volume mount paths")
	}
}

func openNamedWorkDir(name string, access uint32) (windows.Handle, error) {
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(ptr, access, workDirShare, nil, windows.OPEN_EXISTING, workDirFlags, 0)
}

func openRelativeWorkDir(parent windows.Handle, component string) (windows.Handle, error) {
	name, err := windows.NewNTUnicodeString(component)
	if err != nil {
		return 0, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    name,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	open := func(access uint32) error {
		err := windows.NtCreateFile(&h, access, &attrs, &status, nil, 0, workDirShare,
			windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
		var ntStatus windows.NTStatus
		if errors.As(err, &ntStatus) {
			return ntStatus.Errno()
		}
		return err
	}
	err = open(workDirAccess | windows.READ_CONTROL)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		err = open(workDirAccess)
	}
	return h, err
}

func queryWorkDirInfo[T any](handle windows.Handle, class uint32) (T, error) {
	var value T
	err := windows.GetFileInformationByHandleEx(handle, class, (*byte)(unsafe.Pointer(&value)), uint32(unsafe.Sizeof(value)))
	return value, err
}

func readHeldDirectory(handle windows.Handle, root bool) (heldDirectory, *workDirError) {
	type attributeTag struct{ Attributes, ReparseTag uint32 }
	type standardInfo struct {
		AllocationSize, EndOfFile int64
		NumberOfLinks             uint32
		DeletePending, Directory  byte
		_                         [2]byte
	}
	fail := func(reason string, err error) (heldDirectory, *workDirError) {
		return heldDirectory{}, rejectWorkDir("component_info", reason, unavailableWorkDir, root, err)
	}
	attr, err := queryWorkDirInfo[attributeTag](handle, windows.FileAttributeTagInfo)
	if err != nil {
		return fail("attributes_unavailable", err)
	}
	std, err := queryWorkDirInfo[standardInfo](handle, windows.FileStandardInfo)
	if err != nil {
		return fail("standard_info_unavailable", err)
	}
	a := directoryAttributes{reparse: attr.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0,
		directory: std.Directory != 0 && attr.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, deletePending: std.DeletePending != 0}
	if why := a.rejection(); why != "" {
		code := invalidWorkDir
		if root || a.deletePending {
			code = unavailableWorkDir
		}
		return heldDirectory{}, rejectWorkDir("component_info", why, code, root, nil)
	}
	flags, err := queryWorkDirInfo[uint32](handle, windows.FileCaseSensitiveInfo)
	if err != nil {
		return fail("case_sensitivity_unavailable", err)
	}
	a.caseSensitive = flags != 0
	if why := a.rejection(); why != "" {
		code := invalidWorkDir
		if root {
			code = unavailableWorkDir
		}
		return heldDirectory{}, rejectWorkDir("component_info", why, code, root, nil)
	}
	id, err := queryWorkDirInfo[fileIdentity](handle, windows.FileIdInfo)
	if err != nil || id.FileID == ([16]byte{}) {
		return fail("file_id_unavailable", err)
	}
	path, err := finalHandlePath(handle, volumeNameGUID)
	if err != nil {
		return fail("guid_path_unavailable", err)
	}
	final, err := parseFinalWorkDir(path)
	if err != nil {
		return fail("invalid_guid_path", nil)
	}
	return heldDirectory{id: id, final: final}, nil
}

func finalHandlePath(handle windows.Handle, flags uint32) (string, error) {
	buf := make([]uint16, 260)
	for {
		n, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), flags)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if n > 32768 {
			return "", errors.New("normalized directory path too long")
		}
		buf = make([]uint16, n+1)
	}
}

func readWorkDirACL(handle windows.Handle) (workDirACL, error) {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return workDirACL{}, err
	}
	defer runtime.KeepAlive(sd)
	var result workDirACL
	owner, _, err := sd.Owner()
	if err != nil {
		return result, err
	}
	if owner != nil {
		result.owner = owner.String()
	}
	control, _, err := sd.Control()
	if err != nil {
		return result, err
	}
	result.protected = control&windows.SE_DACL_PROTECTED != 0
	if control&windows.SE_DACL_PRESENT == 0 {
		return result, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return result, err
	}
	result.hasDACL = true
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return result, err
		}
		entry := workDirACE{inherited: ace.Header.AceFlags&windows.INHERITED_ACE != 0,
			inheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, windows.ACCESS_DENIED_ACE_TYPE:
			const sidOffset = int(unsafe.Offsetof(windows.ACCESS_ALLOWED_ACE{}.SidStart))
			size := int(ace.Header.AceSize)
			if size < sidOffset+8 {
				return result, fmt.Errorf("ACE %d has a truncated SID", i)
			}
			raw := unsafe.Slice((*byte)(unsafe.Pointer(ace)), size)
			if size != sidOffset+8+4*int(raw[sidOffset+1]) {
				return result, fmt.Errorf("ACE %d has an invalid SID size", i)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsValid() {
				return result, fmt.Errorf("ACE %d has an invalid SID", i)
			}
			entry.known = ace.Header.AceFlags & ^uint8(0x1f) == 0
			entry.allow = ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE
			entry.sid = sid.String()
			entry.mask = uint32(ace.Mask)
		}
		result.entries = append(result.entries, entry)
	}
	return result, nil
}
