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

func useShared(string) func() { return func() {} }

func aloneOnShared(string) (func(), bool) { return nil, false }

func umask() os.FileMode { return 0 }
