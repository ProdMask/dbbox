//go:build !linux

package engine

import "context"

func hasGlibcLoader() bool { return true }

func librariesMissing(context.Context, string) bool { return false }

func (m *Manager) prepareLibraries(context.Context, string, string, string) error { return nil }
