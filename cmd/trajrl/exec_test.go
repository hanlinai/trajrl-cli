package main

import (
	"os"
	"testing"
)

func TestOutMode(t *testing.T) {
	for _, c := range []struct {
		keep      bool
		old, sent os.FileMode
		sentOK    bool
		mask      os.FileMode
		goos      string
		want      os.FileMode
	}{
		{false, 0, 0o755, true, 0o027, "linux", 0o750},
		{false, 0, 0o400, true, 0o022, "linux", 0o400},
		{false, 0, 0, false, 0o077, "linux", 0o600},
		{true, 0o644, 0o400, true, 0o022, "linux", 0o644},
		{false, 0, 0o400, true, 0, "windows", 0o600},
		{false, 0, 0o444, true, 0, "windows", 0o644},
		{false, 0, 0o755, true, 0, "windows", 0o755},
		{false, 0, 0, false, 0, "windows", 0o600},
		{true, 0o444, 0o644, true, 0, "windows", 0o644},
	} {
		if got := outMode(c.keep, c.old, c.sent, c.sentOK, c.mask, c.goos); got != c.want {
			t.Errorf("%s: keep %v old %04o, sent %04o (%v), umask %04o: %04o, want %04o", c.goos, c.keep, c.old, c.sent, c.sentOK, c.mask, got, c.want)
		}
	}
}
