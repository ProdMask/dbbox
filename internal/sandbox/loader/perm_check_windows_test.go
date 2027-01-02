//go:build windows

package loader

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// verifyOwnerOnlyFilePermissions asserts on Windows that path has a protected
// DACL (SE_DACL_PROTECTED) granting access strictly to the current user and
// Local SYSTEM (never Everyone, BUILTIN\Users, or Authenticated Users).
func verifyOwnerOnlyFilePermissions(path string) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("get current user SID: %w", err)
	}
	userSID, err := tu.User.Sid.Copy()
	if err != nil {
		return fmt.Errorf("copy current user SID: %w", err)
	}

	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("GetNamedSecurityInfo(%q): %w", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("sd.Control(%q): %w", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("file %q does not have SE_DACL_PROTECTED set", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("file %q has missing or nil DACL: %w", path, err)
	}

	sawUser := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("GetAce(%d): %w", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if aceSID.IsWellKnown(windows.WinWorldSid) ||
			aceSID.IsWellKnown(windows.WinBuiltinUsersSid) ||
			aceSID.IsWellKnown(windows.WinAuthenticatedUserSid) {
			return fmt.Errorf("file %q DACL grants unsafe principal %s", path, aceSID.String())
		}
		if aceSID.Equals(userSID) {
			sawUser = true
			continue
		}
		if !aceSID.IsWellKnown(windows.WinLocalSystemSid) {
			return fmt.Errorf("file %q DACL grants unexpected principal %s", path, aceSID.String())
		}
	}
	if !sawUser {
		return fmt.Errorf("file %q DACL missing current user SID %s", path, userSID.String())
	}
	return nil
}
