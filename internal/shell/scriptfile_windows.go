//go:build windows

package shell

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"golang.org/x/sys/windows"
)

func currentProcessUserSID() (string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return "", formatWin32Error("OpenProcessToken", err)
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", formatWin32Error("GetTokenUser", err)
	}
	return user.User.Sid.String(), nil
}

func buildScriptSecurityDescriptor(ownerSID, dedicatedSID string, directory bool) (*windows.SECURITY_DESCRIPTOR, error) {
	if _, err := windows.StringToSid(ownerSID); err != nil {
		return nil, fmt.Errorf("invalid owner SID: %w", err)
	}
	if _, err := windows.StringToSid(dedicatedSID); err != nil {
		return nil, fmt.Errorf("invalid dedicated user SID: %w", err)
	}
	inherit := ""
	if directory {
		inherit = "OICI"
	}
	// Owner and SYSTEM get Full Access; the dedicated standard user gets Read & Execute only (FRFX).
	sddl := fmt.Sprintf("O:%sD:P(A;%s;FA;;;%s)(A;%s;FA;;;SY)(A;%s;FRFX;;;%s)", ownerSID, inherit, ownerSID, inherit, inherit, dedicatedSID)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, formatWin32Error("SecurityDescriptorFromString", err)
	}
	return sd, nil
}

func openRelativeDirForProtection(parent windows.Handle, component string) (windows.Handle, error) {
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
	access := uint32(workDirAccess | windows.READ_CONTROL | windows.WRITE_DAC)
	err = windows.NtCreateFile(&h, access, &attrs, &status, nil, 0, windows.FILE_SHARE_READ,
		windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	var ntStatus windows.NTStatus
	if errors.As(err, &ntStatus) {
		return 0, ntStatus.Errno()
	}
	return h, err
}

func applyProtectedDACL(handle windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	defer runtime.KeepAlive(sd)
	dacl, defaulted, err := sd.DACL()
	if err != nil {
		return formatWin32Error("GetSecurityDescriptorDacl", err)
	}
	if defaulted || dacl == nil {
		return errors.New("script security descriptor has no explicit DACL")
	}
	const info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		return formatWin32Error("SetSecurityInfo", err)
	}
	return nil
}

func verifyScriptsDirOwner(handle windows.Handle, ownerSID string) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return formatWin32Error("GetSecurityInfo(scripts directory)", err)
	}
	defer runtime.KeepAlive(sd)
	owner, _, err := sd.Owner()
	if err != nil {
		return formatWin32Error("GetSecurityDescriptorOwner(scripts directory)", err)
	}
	if owner == nil || owner.String() != ownerSID {
		return errors.New("scripts directory is not owned by the gateway user")
	}
	return nil
}

type tempScriptFile struct {
	path string
	dir  windows.Handle
	file *os.File
	id   fileIdentity
}

// createTempScriptFile writes script (with UTF-8 BOM) into a protected .ps1 file inside
// <dosRoot>\.tgw-scripts\exec-<uuid>.ps1 where the dedicated user has read/execute-only access.
func createTempScriptFile(guard *workDirGuard, dosRoot, expectedSID, script string) (*tempScriptFile, error) {
	ownerSID, err := currentProcessUserSID()
	if err != nil {
		return nil, err
	}
	dirSD, err := buildScriptSecurityDescriptor(ownerSID, expectedSID, true)
	if err != nil {
		return nil, err
	}
	defer runtime.KeepAlive(dirSD)
	fileSD, err := buildScriptSecurityDescriptor(ownerSID, expectedSID, false)
	if err != nil {
		return nil, err
	}
	defer runtime.KeepAlive(fileSD)

	scriptsDirPath := filepath.Join(dosRoot, internalScriptsDirName)
	dirHandle, openErr := openRelativeDirForProtection(guard.rootHandle, internalScriptsDirName)
	if errors.Is(openErr, windows.ERROR_FILE_NOT_FOUND) || errors.Is(openErr, windows.ERROR_PATH_NOT_FOUND) {
		dirPtr, err := windows.UTF16PtrFromString(scriptsDirPath)
		if err != nil {
			return nil, err
		}
		dirSA := windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: dirSD,
		}
		if err := windows.CreateDirectory(dirPtr, &dirSA); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, formatWin32Error("CreateDirectory(.tgw-scripts)", err)
		}
		dirHandle, openErr = openRelativeDirForProtection(guard.rootHandle, internalScriptsDirName)
	}
	if openErr != nil {
		return nil, fmt.Errorf("open scripts directory: %w", openErr)
	}
	s := &tempScriptFile{dir: dirHandle}
	cleanup := true
	defer func() {
		if cleanup {
			s.cleanup()
		}
	}()

	dirHeld, failure := readHeldDirectory(dirHandle, false)
	if failure != nil {
		return nil, fmt.Errorf("verify scripts directory: %w", failure)
	}
	if dirHeld.id.VolumeSerial != guard.root.id.VolumeSerial ||
		!guard.root.final.contains(dirHeld.final) ||
		len(dirHeld.final.parts) != len(guard.root.final.parts)+1 ||
		!strings.EqualFold(dirHeld.final.parts[len(dirHeld.final.parts)-1], internalScriptsDirName) {
		return nil, errors.New("scripts directory escaped verified root")
	}
	if err := verifyScriptsDirOwner(dirHandle, ownerSID); err != nil {
		return nil, err
	}
	if err := applyProtectedDACL(dirHandle, dirSD); err != nil {
		return nil, fmt.Errorf("protect scripts directory: %w", err)
	}

	id, err := newShellUUID()
	if err != nil {
		return nil, fmt.Errorf("generate script id: %w", err)
	}
	scriptName := "exec-" + id + ".ps1"
	scriptPath := filepath.Join(scriptsDirPath, scriptName)
	scriptPtr, err := windows.UTF16PtrFromString(scriptPath)
	if err != nil {
		return nil, err
	}
	fileSA := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: fileSD,
	}
	const flags = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT
	fileHandle, err := windows.CreateFile(
		scriptPtr,
		windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ,
		&fileSA,
		windows.CREATE_NEW,
		flags,
		0,
	)
	if err != nil {
		return nil, formatWin32Error("CreateFile(script)", err)
	}

	s.path = scriptPath
	s.file = os.NewFile(uintptr(fileHandle), scriptPath)
	s.id, err = scriptFileIdentity(fileHandle)
	if err != nil {
		return nil, err
	}
	finalGUID, err := finalHandlePath(fileHandle, volumeNameGUID)
	if err != nil {
		return nil, formatWin32Error("GetFinalPathNameByHandle(script)", err)
	}
	finalParsed, err := parseFinalWorkDir(finalGUID)
	if err != nil || !dirHeld.final.contains(finalParsed) || len(finalParsed.parts) != len(dirHeld.final.parts)+1 ||
		!strings.EqualFold(finalParsed.parts[len(finalParsed.parts)-1], scriptName) {
		return nil, errors.New("created script file escaped scripts directory")
	}

	if err := writeScriptFileContent(s.file, script); err != nil {
		return nil, err
	}
	if err := s.file.Sync(); err != nil {
		return nil, err
	}

	// PowerShell readers need not share write access. Keep delete denied
	// across the writer-to-reader handoff, then verify the bytes again
	// under the final handle that denies both writes and deletes.
	pin, err := s.openVerified(windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(pin)
	if err := s.file.Close(); err != nil {
		return nil, err
	}
	reader, err := s.openVerified(windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		return nil, err
	}
	s.file = os.NewFile(uintptr(reader), scriptPath)
	if err := verifyScriptFileContent(s.file, script); err != nil {
		return nil, err
	}
	cleanup = false
	return s, nil
}

func scriptFileIdentity(h windows.Handle) (fileIdentity, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fileIdentity{}, formatWin32Error("GetFileInformationByHandle(script)", err)
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fileIdentity{}, errors.New("expected a regular script file with a single link")
	}
	id, err := queryWorkDirInfo[fileIdentity](h, windows.FileIdInfo)
	if err != nil {
		return fileIdentity{}, formatWin32Error("GetFileInformationByHandleEx(script)", err)
	}
	if id.FileID == ([16]byte{}) {
		return fileIdentity{}, errors.New("script file identity unavailable")
	}
	return id, nil
}

func (s *tempScriptFile) openVerified(access, share uint32) (windows.Handle, error) {
	ptr, err := windows.UTF16PtrFromString(s.path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(ptr, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, formatWin32Error("CreateFile(reopen script)", err)
	}
	id, err := scriptFileIdentity(h)
	if err == nil && id != s.id {
		err = errors.New("temporary script identity changed")
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

func (s *tempScriptFile) remove() error {
	h, err := s.openVerified(windows.DELETE|windows.FILE_READ_ATTRIBUTES, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	// Set disposition on the same handle we checked. Never unlink by path.
	return deleteTransferHandle(h)
}

func (s *tempScriptFile) cleanup() {
	defer windows.CloseHandle(s.dir)
	if s.file == nil {
		return
	}
	_ = s.file.Close()
	for attempt := 0; attempt < 3; attempt++ {
		err := s.remove()
		if _, statErr := os.Lstat(s.path); os.IsNotExist(statErr) {
			return
		}
		log.Printf("Temporary script removal attempt %d failed: %v", attempt+1, err)
		if attempt < 2 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	fsutil.RecordStorageFailure("temporary script removal unconfirmed")
}
