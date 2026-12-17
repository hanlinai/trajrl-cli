package keycmd

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

var errSSHHostKeyMismatch = errors.New("the sandbox answered with an SSH host key other than the one pinned at its first boot")

// errSSHHostKeyShown ends the handshake once the sandbox has signed the key
// exchange with its host key: that is the answer, and the service request
// and authentication after it would cost two more round trips.
var errSSHHostKeyShown = errors.New("the sandbox showed its SSH host key")

func sshHandshake(entry *ssh.Client, name, hostKey string, timeout time.Duration) error {
	var pinned ssh.PublicKey
	if hostKey != "" {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
		if err != nil {
			return fmt.Errorf("%s's pinned SSH host key: %w", name, err)
		}
		pinned = k
	}
	conn, err := entry.Dial("tcp", name+":22")
	if err != nil {
		return err
	}
	defer conn.Close()
	t := time.AfterFunc(timeout, func() { conn.Close() })
	defer t.Stop()
	exchanged, mismatch := false, false
	cfg := &ssh.ClientConfig{User: "root", HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if pinned != nil && !bytes.Equal(k.Marshal(), pinned.Marshal()) {
			mismatch = true
			return errSSHHostKeyMismatch
		}
		exchanged = true
		return errSSHHostKeyShown
	}}
	if pinned != nil {
		cfg.HostKeyAlgorithms = []string{pinned.Type()}
		if pinned.Type() == ssh.KeyAlgoRSA {
			cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
	}
	c, _, _, err := ssh.NewClientConn(conn, name+":22", cfg)
	if err == nil {
		c.Close()
		return nil
	}
	if exchanged {
		return nil
	}
	if mismatch {
		return errSSHHostKeyMismatch
	}
	return err
}
