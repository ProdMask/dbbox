//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllAccess is the Win32 FILE_ALL_ACCESS mask (0x001F01FF).
const fileAllAccess windows.ACCESS_MASK = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF

// Standard Win32 ACE_TYPE constants from winnt.h not all exported by x/sys/windows.
const (
	aceTypeSystemAudit               uint8 = 0x2
	aceTypeAccessDeniedObject        uint8 = 0x6
	aceTypeSystemAuditObject         uint8 = 0x7
	aceTypeAccessDeniedCallback      uint8 = 0xA
	aceTypeAccessDeniedCallbackObj   uint8 = 0xC
	aceTypeSystemAuditCallback       uint8 = 0xD
	aceTypeSystemAuditCallbackObject uint8 = 0xF
)

// EnsureOwnerOnlyDir creates path (and any missing parents), applies a
// protected owner-only DACL via handle-based SetSecurityInfo granting full
// control strictly to the current user and Local SYSTEM (S-1-5-18), and
// verifies the resulting directory via VerifyNoSymlinkDir.
func EnsureOwnerOnlyDir(path string) error {
	h, err := openNoFollowHandle(path, true, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return err
		}
		if mkErr := os.MkdirAll(path, 0o700); mkErr != nil {
			return fmt.Errorf("create owner-only directory %q: %w", path, mkErr)
		}
		h, err = openNoFollowHandle(path, true, windows.READ_CONTROL|windows.WRITE_DAC)
		if err != nil {
			return err
		}
	}

	setErr := setProtectedOwnerOnlyDACLHandle(h, true)
	_ = windows.CloseHandle(h)
	if setErr != nil {
		return fmt.Errorf("apply protected owner-only DACL to directory %q: %w", path, setErr)
	}
	return VerifyNoSymlinkDir(path)
}

// EnforceOwnerOnlyFile applies a protected owner-only DACL via handle-based
// SetSecurityInfo granting full control strictly to the current user and Local
// SYSTEM (S-1-5-18). Symlinks, junctions/reparse points, directories, and other
// non-regular files are rejected.
func EnforceOwnerOnlyFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("lstat file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file %q (mode %s)", path, fi.Mode())
	}

	h, err := openNoFollowHandle(path, false, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	if err := setProtectedOwnerOnlyDACLHandle(h, false); err != nil {
		return fmt.Errorf("apply protected owner-only DACL to file %q: %w", path, err)
	}
	return nil
}

// VerifyNoSymlinkDir verifies via handle-based syscalls (CreateFile with
// FILE_FLAG_OPEN_REPARSE_POINT + GetFileInformationByHandle + GetSecurityInfo)
// that path is a real directory (not a symlink or NTFS junction), owned by the
// current user (or SYSTEM/Administrators when elevated), with a non-nil DACL
// granting access strictly to safe principals and failing closed on unknown
// allow ACE types.
func VerifyNoSymlinkDir(path string) error {
	h, err := openNoFollowHandle(path, true, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("get security info for %q: %w", path, err)
	}
	if sd == nil {
		return fmt.Errorf("directory %q returned nil security descriptor", path)
	}

	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("inspect owner of %q: %w", path, err)
	}
	ownerOK := ownerSID.Equals(userSID) ||
		ownerSID.IsWellKnown(windows.WinLocalSystemSid) ||
		(windows.GetCurrentProcessToken().IsElevated() && ownerSID.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	if !ownerOK {
		return fmt.Errorf("directory %q owned by unexpected SID %s", path, ownerSID.String())
	}

	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("directory %q has missing or permissive nil DACL", path)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d for %q: %w", i, path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if aceSID.IsWellKnown(windows.WinBuiltinUsersSid) ||
				aceSID.IsWellKnown(windows.WinWorldSid) ||
				aceSID.IsWellKnown(windows.WinAuthenticatedUserSid) {
				return fmt.Errorf("directory %q grants access to unsafe principal %s", path, aceSID.String())
			}
			if !aceSID.Equals(userSID) &&
				!aceSID.IsWellKnown(windows.WinLocalSystemSid) &&
				!aceSID.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				return fmt.Errorf("directory %q grants access to unexpected principal %s", path, aceSID.String())
			}
		case windows.ACCESS_DENIED_ACE_TYPE,
			aceTypeAccessDeniedObject,
			aceTypeAccessDeniedCallback,
			aceTypeAccessDeniedCallbackObj,
			aceTypeSystemAudit,
			aceTypeSystemAuditObject,
			aceTypeSystemAuditCallback,
			aceTypeSystemAuditCallbackObject:
			// Known deny and audit ACE types do not grant access.
			continue
		default:
			return fmt.Errorf("directory %q contains unsupported ACE type 0x%02x", path, ace.Header.AceType)
		}
	}
	return nil
}

// openNoFollowHandle opens an existing file or directory without traversing
// symlinks or NTFS junctions, verifies FILE_ATTRIBUTE_REPARSE_POINT is clear
// and directory/regular-file type matches wantDir, and returns the handle.
func openNoFollowHandle(path string, wantDir bool, access uint32) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("invalid path %q: %w", path, err)
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS

	h, err := windows.CreateFile(p16, access, shareAll, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open %q without following reparse points: %w", path, err)
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("inspect file attributes for %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("refusing symlink or reparse point at %q", path)
	}
	isDir := (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	if wantDir && !isDir {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("path %q is not a directory", path)
	}
	if !wantDir && isDir {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("expected regular file, got directory %q", path)
	}
	if !wantDir {
		ft, err := windows.GetFileType(h)
		if err != nil || ft != windows.FILE_TYPE_DISK {
			_ = windows.CloseHandle(h)
			return windows.InvalidHandle, fmt.Errorf("refusing non-disk file %q", path)
		}
	}
	return h, nil
}

// createOwnerOnlyTempFile creates a new exclusive file with WRITE_DAC access
// and applies the protected owner-only DACL via SetSecurityInfo while the file
// is still empty (0 bytes), before returning the open *os.File for writing.
func createOwnerOnlyTempFile(path string) (*os.File, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("invalid temp file path %q: %w", path, err)
	}
	const access = windows.GENERIC_WRITE | windows.READ_CONTROL | windows.WRITE_DAC
	const flags = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT

	// Exclusive share mode (0) prevents any other process from opening the
	// temp file while its protected DACL is applied and secret bytes are written.
	h, err := windows.CreateFile(p16, access, 0, nil, windows.CREATE_NEW, flags, 0)
	if err != nil {
		return nil, err
	}
	if err := setProtectedOwnerOnlyDACLHandle(h, false); err != nil {
		_ = windows.CloseHandle(h)
		_ = RemoveWithRetry(path)
		return nil, fmt.Errorf("apply protected owner-only DACL before write on %q: %w", path, err)
	}
	return os.NewFile(uintptr(h), path), nil
}

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("query current token user SID: %w", err)
	}
	sid, err := tu.User.Sid.Copy()
	if err != nil {
		return nil, fmt.Errorf("copy current user SID: %w", err)
	}
	return sid, nil
}

func setProtectedOwnerOnlyDACLHandle(h windows.Handle, isDir bool) error {
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("create SYSTEM SID: %w", err)
	}

	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(userSID)
	pinner.Pin(systemSID)

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
	}
	if !userSID.Equals(systemSID) {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		})
	}

	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build owner-only ACL: %w", err)
	}

	return windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// inspectFileDACL reads back the path's DACL via handle-based GetSecurityInfo
// and returns whether SE_DACL_PROTECTED is set, the SID strings present in the
// DACL, and the current user's SID string.
func inspectFileDACL(path string) (bool, []string, string, error) {
	userSID, err := currentUserSID()
	if err != nil {
		return false, nil, "", err
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, nil, "", err
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS
	h, err := windows.CreateFile(p16, windows.READ_CONTROL, shareAll, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return false, nil, "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, nil, "", err
	}
	if sd == nil {
		return false, nil, "", fmt.Errorf("nil security descriptor for %q", path)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return false, nil, "", err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, nil, "", err
	}
	if dacl == nil {
		return (ctrl & windows.SE_DACL_PROTECTED) != 0, nil, userSID.String(), nil
	}

	sids := make([]string, 0, dacl.AceCount)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, nil, "", err
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sids = append(sids, aceSID.String())
	}
	return (ctrl & windows.SE_DACL_PROTECTED) != 0, sids, userSID.String(), nil
}

// grantWorldAccessForTest adds an Everyone (S-1-1-0) read ACE to path so tests
// can verify VerifyNoSymlinkDir rejects overly permissive DACLs on Windows.
func grantWorldAccessForTest(path string) error {
	h, err := openNoFollowHandle(path, true, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(userSID)
	pinner.Pin(worldSID)

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
		{
			AccessPermissions: windows.FILE_GENERIC_READ,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(worldSID),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
