package main

import "context"

// hangupContext has nothing to add on Windows: Go reports a console window that is
// closed as SIGTERM, and a write to a closed stdout just fails.
func hangupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return ctx, func() {}
}
