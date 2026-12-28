package ownerkey

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"

	"golang.org/x/term"

	"github.com/hanlinai/trajrl-cli/internal/proto"
)

// ExpectedRTMR3 is the RTMR3 a running sandbox shows when the owner whose
// master secret this is unlocked it (proto.RTMR3OwnerUnlock) and its root is
// image (a digest, or proto.ImageBase): proto.RTMR3Running.
func ExpectedRTMR3(m *Master, sandboxID, image string) ([48]byte, error) {
	secret, err := m.DiskSecret(sandboxID)
	if err != nil {
		return [48]byte{}, err
	}
	defer clear(secret)
	v, err := proto.RTMR3OwnerUnlock(secret)
	if err != nil {
		return [48]byte{}, err
	}
	return proto.RTMR3Running(v, image), nil
}

// KeyFileIn is the key file in an owner's directory.
func KeyFileIn(dir string) string { return dir + string(os.PathSeparator) + "owner.key" }

// ReadPassphraseFile reads a passphrase from a file only its owner can read.
// A passphrase is never taken from the command line.
//
// On Windows the check is skipped: Go reports every file there as 0666 or
// 0444 (Unix modes do not describe its access lists), so the mode says
// nothing about who can read the file.
func ReadPassphraseFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others (mode %04o); a passphrase file must be 0600 or stricter", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(b), "\r\n")), nil
}

// AskSecret asks on the terminal without echo.
func AskSecret(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("there is no terminal to ask on: give -passphrase-file")
	}
	fmt.Fprint(os.Stderr, prompt)
	p, err := ReadHidden(fd)
	fmt.Fprintln(os.Stderr)
	return p, err
}

func ReadHidden(fd int) ([]byte, error) {
	st, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, os.Interrupt)
	defer func() {
		signal.Stop(sig)
		close(done)
	}()
	go func() {
		select {
		case <-sig:
			term.Restore(fd, st)
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	return term.ReadPassword(fd)
}

// PassphraseFileEnv names the environment variable that names a
// passphrase file, for a program that runs trajrl without a terminal.
const PassphraseFileEnv = "TRAJRL_PASSPHRASE_FILE"

// PassphraseCmdEnv names a command that prints the passphrase.
const PassphraseCmdEnv = "TRAJRL_PASSPHRASE_CMD"

// PassphraseCmd is -passphrase-cmd.
var PassphraseCmd string

// RunPassphraseCmd runs command with the system's shell and returns what it
// prints, without the line end.
func RunPassphraseCmd(command string) ([]byte, error) {
	c := shell(command)
	c.Stderr = os.Stderr
	b, err := c.Output()
	if err != nil {
		clear(b)
		return nil, fmt.Errorf("the passphrase command failed: %w", err)
	}
	p := bytes.TrimRight(b, "\r\n")
	if len(p) == 0 {
		return nil, errors.New("the passphrase command printed nothing")
	}
	return p, nil
}

// GivenPassphraseCmd is the command of -passphrase-cmd, or the one in the
// environment; the old tools have neither.
func GivenPassphraseCmd() string {
	switch {
	case Tool == "sbxkey":
		return ""
	case PassphraseCmd != "":
		return PassphraseCmd
	}
	return os.Getenv(PassphraseCmdEnv)
}

type needsPassphrase struct{}

func (needsPassphrase) Error() string {
	msg := "the owner key needs its passphrase: give -passphrase-file or " + PassphraseFileEnv
	if Tool != "sbxkey" {
		msg += ", or a command that prints it, -passphrase-cmd or " + PassphraseCmdEnv
	}
	return msg
}

// ErrNeedsPassphrase: the owner key's passphrase was given neither way and
// there is no terminal to ask on (trajrl's exit status 3).
var ErrNeedsPassphrase error = needsPassphrase{}

// GivenPassphrase is Passphrase without the terminal; given is false when
// nothing says where the passphrase is.
func GivenPassphrase(passFile string) (p []byte, given bool, err error) {
	switch file, cmd := os.Getenv(PassphraseFileEnv), GivenPassphraseCmd(); {
	case passFile != "":
		p, err = ReadPassphraseFile(passFile)
	case PassphraseCmd != "" && cmd != "":
		p, err = RunPassphraseCmd(cmd)
	case file != "":
		p, err = ReadPassphraseFile(file)
	case cmd != "":
		p, err = RunPassphraseCmd(cmd)
	default:
		return nil, false, nil
	}
	return p, true, err
}

// Passphrase is the owner key's passphrase, from the first of: passFile
// (-passphrase-file), -passphrase-cmd, the file $TRAJRL_PASSPHRASE_FILE
// names, the command $TRAJRL_PASSPHRASE_CMD, the terminal
// (asked with prompt, without echo). There is no passphrase agent. Without
// any of them it is ErrNeedsPassphrase: a standard input that is not a
// terminal is never read, so nothing waits on it.
func Passphrase(passFile, prompt string) ([]byte, error) {
	if p, given, err := GivenPassphrase(passFile); given {
		return p, err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, ErrNeedsPassphrase
	}
	return AskSecret(prompt)
}

// OpenKeyFile opens the key file in dir with the passphrase from passFile,
// or from where Passphrase finds it.
func OpenKeyFile(dir, passFile string) (*Master, error) {
	path := KeyFileIn(dir)
	pass, err := Passphrase(passFile, "Passphrase of "+path+": ")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	return LoadKeyFile(path, pass)
}
