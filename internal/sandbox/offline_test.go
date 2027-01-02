package sandbox

import "testing"

func TestOfflineByEnv(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, " ": false, "0": false, "false": false, "No": false, "OFF": false,
		"1": true, "true": true, "yes": true, "on": true, "ON ": true, "enabled": true,
	} {
		got := OfflineByEnv(func(k string) string {
			if k == "DBBOX_OFFLINE" {
				return value
			}
			return ""
		})
		if got != want {
			t.Errorf("DBBOX_OFFLINE=%q: %t, want %t", value, got, want)
		}
	}
}
