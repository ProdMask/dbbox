package main

import (
	"runtime/debug"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestProgramVersion(t *testing.T) {
	module := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: "github.com/ProdMask/dbbox", Version: v}}
	}
	for name, tc := range map[string]struct {
		linked string
		info   *debug.BuildInfo
		want   string
	}{
		"release build":     {"v0.2.0", module("v0.1.0"), "v0.2.0"},
		"go install":        {"", module("v0.1.0"), "v0.1.0"},
		"go build, changed": {"", module("v0.1.1-0.20261227153000-0c3c578f0a1b+dirty"), "v0.1.1-0.20261227153000-0c3c578f0a1b+dirty"},
		"go run":            {"", module("(devel)"), sandbox.Version},
		"no build info":     {"", nil, sandbox.Version},
	} {
		if got := programVersion(tc.linked, tc.info); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
