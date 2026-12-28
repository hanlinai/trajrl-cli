//go:build !windows

package main

import (
	"os"
	"os/exec"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

// givePassphrase hands cmd the passphrase through a pipe: it is on no disk,
// in no argument and in no environment.
func givePassphrase(cmd *exec.Cmd, pass []byte) (done func(), err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_, err = w.Write(append(pass[:len(pass):len(pass)], '\n'))
	w.Close()
	if err != nil {
		r.Close()
		return nil, err
	}
	cmd.ExtraFiles = []*os.File{r}
	cmd.Env = append(cmd.Env, ownerkey.PassphraseFileEnv+"=/dev/fd/3")
	return func() { r.Close() }, nil
}
