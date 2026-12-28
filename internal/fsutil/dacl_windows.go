//go:build windows

package fsutil

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	procGetSecurityInfo   = modAdvapi32.NewProc("GetSecurityInfo")
	procGetAclInformation = modAdvapi32.NewProc("GetAclInformation")
	procGetAce            = modAdvapi32.NewProc("GetAce")
)

func verifyPrivateDirDACL(path string) error {
	operator, err := processUserSID()
	if err != nil {
		return err
	}
	const readControl = 0x00020000
	f, err := openWindowsPath("open directory for DACL read", path, readControl, syscall.OPEN_EXISTING, nil, true)
	if err != nil {
		return err
	}
	defer f.Close()

	var owner *syscall.SID
	var dacl unsafe.Pointer
	var sd syscall.Handle
	ret, _, _ := procGetSecurityInfo.Call(f.Fd(), seFileObject, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), 0,
		uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if ret != 0 {
		return windowsCallError("get security info (GetSecurityInfo)", syscall.Errno(ret))
	}
	defer syscall.LocalFree(sd)
	if owner == nil {
		return fmt.Errorf("missing directory owner SID")
	}
	ownerSID, err := owner.String()
	if err != nil {
		return windowsCallError("convert directory owner SID to string", err)
	}
	if dacl == nil {
		return fmt.Errorf("missing or NULL DACL grants full access to Everyone (S-1-1-0)")
	}
	entries, err := readDACLACEs(dacl)
	if err != nil {
		return err
	}
	return checkPrivateDirDACL(operator, ownerSID, entries)
}

func readDACLACEs(dacl unsafe.Pointer) ([]daclACE, error) {
	const aclSizeInformation = 2
	var info struct {
		AceCount      uint32
		AclBytesInUse uint32
		AclBytesFree  uint32
	}
	ok, _, callErr := procGetAclInformation.Call(uintptr(dacl), uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), aclSizeInformation)
	if ok == 0 {
		return nil, windowsCallError("get ACL size information (GetAclInformation)", callErr)
	}
	entries := make([]daclACE, 0, info.AceCount)
	for i := 0; i < int(info.AceCount); i++ {
		var ace unsafe.Pointer
		ok, _, callErr := procGetAce.Call(uintptr(dacl), uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if ok == 0 {
			return nil, windowsCallError(fmt.Sprintf("read ACE %d (GetAce)", i), callErr)
		}
		header := (*[4]byte)(ace)
		size := binary.LittleEndian.Uint16(header[2:4])
		if size < uint16(len(header)) {
			return nil, fmt.Errorf("read ACE %d: invalid ACE size %d", i, size)
		}
		entry, err := parseDACLACE(i, unsafe.Slice((*byte)(ace), int(size)))
		if err != nil {
			return nil, fmt.Errorf("read ACE %d: %w", i, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func parseDACLACE(index int, ace []byte) (daclACE, error) {
	const (
		accessAllowed               = 0x00
		accessDenied                = 0x01
		accessAllowedObject         = 0x05
		accessDeniedObject          = 0x06
		accessAllowedCallback       = 0x09
		accessDeniedCallback        = 0x0a
		accessAllowedCallbackObject = 0x0b
		accessDeniedCallbackObject  = 0x0c
	)
	sidOffset := 8 // ACE_HEADER and ACCESS_MASK
	switch ace[0] {
	case accessAllowed, accessDenied, accessAllowedCallback, accessDeniedCallback:
	case accessAllowedObject, accessDeniedObject, accessAllowedCallbackObject, accessDeniedCallbackObject:
		if len(ace) < 12 {
			return daclACE{}, fmt.Errorf("truncated object ACE flags")
		}
		flags := binary.LittleEndian.Uint32(ace[8:12])
		sidOffset = 12
		const objectTypePresent, inheritedObjectTypePresent = 1, 2
		if flags & ^uint32(objectTypePresent|inheritedObjectTypePresent) != 0 {
			return daclACE{}, fmt.Errorf("unsupported object ACE flags %#x", flags)
		}
		if flags&objectTypePresent != 0 {
			sidOffset += 16 // ObjectType GUID
		}
		if flags&inheritedObjectTypePresent != 0 {
			sidOffset += 16 // InheritedObjectType GUID
		}
	default:
		return daclACE{}, fmt.Errorf("unsupported ACE type %#x", ace[0])
	}
	const sidHeaderSize = 8
	if len(ace) < sidOffset+sidHeaderSize || len(ace) < sidOffset+sidHeaderSize+4*int(ace[sidOffset+1]) {
		return daclACE{}, fmt.Errorf("truncated ACE SID")
	}
	sid, err := (*syscall.SID)(unsafe.Pointer(&ace[sidOffset])).String()
	if err != nil {
		return daclACE{}, windowsCallError("convert ACE SID to string", err)
	}
	allow := ace[0] == accessAllowed || ace[0] == accessAllowedCallback ||
		ace[0] == accessAllowedObject || ace[0] == accessAllowedCallbackObject
	return daclACE{index: index, sid: sid, mask: binary.LittleEndian.Uint32(ace[4:8]), allow: allow}, nil
}
