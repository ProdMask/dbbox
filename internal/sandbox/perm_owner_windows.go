//go:build windows

package sandbox

import (
	"golang.org/x/sys/windows"
)

// trustedOwner reports whether a folder of owner is safe to use for user.
func trustedOwner(owner, user *windows.SID, isAdmin bool) bool {
	return owner.Equals(user) ||
		owner.IsWellKnown(windows.WinLocalSystemSid) ||
		(isAdmin && owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// isAdministrator reports whether the user belongs to the Administrators group,
// also in a normal terminal. There the token has the group only to deny access,
// so Token.IsMember says no.
func isAdministrator() bool {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return false
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.Equals(admins) {
			return true
		}
	}
	return false
}

func ownerOf(dir string) (*windows.SID, error) {
	h, err := openNoFollowHandle(dir, true, windows.READ_CONTROL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, err
	}
	return owner.Copy()
}

func setOwner(dir string, owner *windows.SID) error {
	h, err := openNoFollowHandle(dir, true, windows.READ_CONTROL|windows.WRITE_OWNER)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}

// ownByUser gives a folder that was created in an administrator terminal, and so
// belongs to the Administrators group, to the user. Without that it could not be
// used from a normal terminal.
func ownByUser(dir string) {
	user, err := currentUserSID()
	if err != nil {
		return
	}
	if owner, err := ownerOf(dir); err == nil && owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		_ = setOwner(dir, user)
	}
}
