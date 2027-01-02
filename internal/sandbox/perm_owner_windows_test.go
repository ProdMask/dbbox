//go:build windows

package sandbox

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func wellKnownSID(t *testing.T, kind windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(kind)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func TestTrustedOwner(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	for _, tc := range []struct {
		name    string
		owner   *windows.SID
		isAdmin bool
		want    bool
	}{
		{"the user", user, false, true},
		{"the system", wellKnownSID(t, windows.WinLocalSystemSid), false, true},
		{"administrators, the user is one", admins, true, true},
		{"administrators, the user is none", admins, false, false},
		{"another group", wellKnownSID(t, windows.WinBuiltinUsersSid), true, false},
	} {
		if got := trustedOwner(tc.owner, user, tc.isAdmin); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// In an administrator terminal new folders belong to the Administrators group.
// In a normal one this only checks that nothing gets lost.
func TestEnsureOwnerOnlyDir_BelongsToTheUser(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := EnsureOwnerOnlyDir(dir); err != nil {
		t.Fatal(err)
	}
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := ownerOf(dir)
	if err != nil || !owner.Equals(user) {
		t.Fatalf("owner is %s, want %s (%v)", owner, user, err)
	}
	// The same call as for a folder of the Administrators group.
	if err := setOwner(dir, user); err != nil {
		t.Fatalf("set the owner: %v", err)
	}
	if err := VerifyNoSymlinkDir(dir); err != nil {
		t.Fatal(err)
	}
}

func TestIsAdministratorAgreesWithTheToken(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() && !isAdministrator() {
		t.Fatal("an elevated process belongs to the Administrators group")
	}
	t.Logf("administrator: %v, elevated: %v", isAdministrator(), windows.GetCurrentProcessToken().IsElevated())
}
