package cli_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/cli"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

func TestRun_SendsProgressToStderr(t *testing.T) {
	var stdout, stderr, own bytes.Buffer
	for name, tc := range map[string]struct{ set, want io.Writer }{
		"default":         {nil, &stderr},
		"set by embedder": {&own, &own},
	} {
		t.Run(name, func(t *testing.T) {
			var got sandbox.Options
			cli.Run(context.Background(), []string{"up", "--json"}, cli.Config{
				Stdout:         &stdout,
				Stderr:         &stderr,
				SandboxOptions: sandbox.Options{Progress: tc.set},
				ManagerFactory: func(opts sandbox.Options) (*manager.Manager, error) {
					got = opts
					return nil, errors.New("stop here")
				},
			})
			if got.Progress != tc.want {
				t.Fatalf("Progress = %T %p, want %p", got.Progress, got.Progress, tc.want)
			}
		})
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout: %q", stdout.String())
	}
}
