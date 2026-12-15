//go:build !unix

package main

import (
	"context"
	"os"
	"os/exec"
	"time"
)

func detach(*exec.Cmd) {}

func lockShared(context.Context, string, time.Duration) (func(), bool) { return func() {}, true }

func umask() os.FileMode { return 0 }
