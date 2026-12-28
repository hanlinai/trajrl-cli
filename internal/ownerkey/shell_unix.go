//go:build !windows

package ownerkey

import "os/exec"

func shell(command string) *exec.Cmd { return exec.Command("sh", "-c", command) }
