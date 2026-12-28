//go:build windows

package ownerkey

import (
	"os/exec"
	"syscall"
)

// shell hands cmd.exe the line as it is: it does not read the \" that Go
// writes for a quote.
func shell(command string) *exec.Cmd {
	c := exec.Command("cmd")
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd /S /C "` + command + `"`}
	return c
}
