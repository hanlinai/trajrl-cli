package passsource

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// A security key keeps no passphrase. It turns a salt into a secret only it
// can compute (hmac-secret), after a touch; the passphrase is sealed with that
// secret in the setting. Without the security key the setting opens nothing,
// and whoever knows the passphrase does not need it.

const fidoRP = "trajrl.com"

var b64 = base64.StdEncoding

func fido(input []string, name string, args ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	var errb bytes.Buffer
	c.Stdin, c.Stderr = strings.NewReader(strings.Join(input, "\n")+"\n"), &errb
	b, err := c.Output()
	defer clear(b)
	if err != nil {
		return nil, fidoError(errb.String(), err)
	}
	return strings.Split(strings.TrimRight(string(b), "\r\n"), "\n"), nil
}

var errNotThisKey = errors.New("this is not the security key that was set up here")

func fidoError(said string, err error) error {
	for code, msg := range map[string]error{
		"FIDO_ERR_NO_CREDENTIALS":      errNotThisKey,
		"FIDO_ERR_INVALID_CREDENTIAL":  errNotThisKey,
		"FIDO_ERR_ACTION_TIMEOUT":      errors.New("nobody touched the security key"),
		"FIDO_ERR_USER_ACTION_TIMEOUT": errors.New("nobody touched the security key"),
		"FIDO_ERR_PIN_INVALID":         errors.New("that is not the security key's PIN"),
		"FIDO_ERR_PIN_BLOCKED":         errors.New("the security key's PIN is blocked"),
		"FIDO_ERR_PIN_AUTH_BLOCKED":    errors.New("too many wrong PINs: take the security key out and put it in again"),
	} {
		if strings.Contains(said, code) {
			return msg
		}
	}
	if said = strings.TrimSpace(said); said != "" {
		return errors.New(said)
	}
	return err
}

func fidoDevices() ([]string, error) {
	lines, err := fido(nil, "fido2-token", "-L")
	if err != nil {
		return nil, err
	}
	var devs []string
	for _, l := range lines {
		if d, _, ok := strings.Cut(l, ": "); ok {
			devs = append(devs, d)
		}
	}
	if len(devs) == 0 {
		return nil, errors.New("no security key is plugged in")
	}
	return devs, nil
}

func fidoReady() (dev string, err error) {
	devs, err := fidoDevices()
	if err != nil {
		return "", err
	}
	if len(devs) > 1 {
		return "", errors.New("several security keys are plugged in: leave only the one to use")
	}
	info, err := fido(nil, "fido2-token", "-I", devs[0])
	if err != nil {
		return "", err
	}
	if !strings.Contains(strings.Join(info, "\n"), "hmac-secret") {
		return "", errors.New("this security key is too old: it does not have hmac-secret")
	}
	return devs[0], nil
}

func touch(why string) { fmt.Fprintf(os.Stderr, "Touch your security key %s.\n", why) }

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func fidoMake() (cred string, err error) {
	dev, err := fidoReady()
	if err != nil {
		return "", err
	}
	touch("to set it up")
	out, err := fido([]string{b64.EncodeToString(random(32)), fidoRP, "trajrl owner key", b64.EncodeToString(random(16))}, "fido2-cred", "-M", "-h", dev, "es256")
	if err != nil {
		return "", err
	}
	if len(out) < 5 || out[4] == "" {
		return "", errors.New("fido2-cred did not answer with a credential")
	}
	return out[4], nil
}

func fidoSecret(cred string, salt []byte, why string) ([]byte, error) {
	devs, err := fidoDevices()
	if err != nil {
		return nil, err
	}
	touch(why)
	err = errNotThisKey
	for _, dev := range devs {
		out, bad := fido([]string{b64.EncodeToString(random(32)), fidoRP, cred, b64.EncodeToString(salt)}, "fido2-assert", "-G", "-h", dev)
		if errors.Is(bad, errNotThisKey) {
			continue
		}
		if bad != nil {
			err = bad
			continue
		}
		secret, bad := b64.DecodeString(out[len(out)-1])
		if len(out) < 5 || bad != nil || len(secret) != 32 {
			return nil, errors.New("fido2-assert did not answer with a secret")
		}
		return secret, nil
	}
	return nil, err
}

func sealer(secret, salt []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, secret, salt, "trajrl/passphrase/fido2/v1", 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func seal(secret, salt, pass []byte) (string, error) {
	a, err := sealer(secret, salt)
	if err != nil {
		return "", err
	}
	n := random(a.NonceSize())
	return b64.EncodeToString(a.Seal(n, n, pass, nil)), nil
}

func unseal(secret, salt []byte, sealed string) ([]byte, error) {
	b, err := b64.DecodeString(sealed)
	if err != nil {
		return nil, err
	}
	a, err := sealer(secret, salt)
	if err != nil {
		return nil, err
	}
	if len(b) < a.NonceSize() {
		return nil, errors.New("the sealed passphrase is cut short")
	}
	return a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], nil)
}

func fidoKeep(s Source, pass []byte) (Source, error) {
	cred, err := fidoMake()
	if err != nil {
		return s, err
	}
	salt := random(32)
	secret, err := fidoSecret(cred, salt, "again, to seal the passphrase")
	if err != nil {
		return s, err
	}
	defer clear(secret)
	sealed, err := seal(secret, salt, pass)
	return Source{From: FIDO2, Ref: cred, Salt: b64.EncodeToString(salt), Sealed: sealed}, err
}

func fidoRead(s Source) ([]byte, error) {
	salt, err := b64.DecodeString(s.Salt)
	if err != nil {
		return nil, err
	}
	secret, err := fidoSecret(s.Ref, salt, "to open your owner key")
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	p, err := unseal(secret, salt, s.Sealed)
	if err != nil {
		return nil, errors.New("the security key does not open the passphrase kept here")
	}
	return p, nil
}
