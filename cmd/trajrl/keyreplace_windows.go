package main

import (
	"os"
	"os/exec"
)

// givePassphrase: Windows hands a child no such pipe, so each step finds the
// passphrase where the key's setting says, or asks.
func givePassphrase(cmd *exec.Cmd, _ []byte) (done func(), err error) {
	cmd.Stdin = os.Stdin
	return func() {}, nil
}
