package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func muxPrefix(host string) string {
	h := sha256.Sum256([]byte(host))
	return filepath.Join(dir(), "cm", hex.EncodeToString(h[:6]))
}

func muxPath(host, key string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	k := sha256.Sum256([]byte(key))
	p := muxPrefix(host) + "-" + hex.EncodeToString(k[:4])
	if !filepath.IsAbs(p) || len(p) > 86 || strings.ContainsAny(p, `%"`) || os.MkdirAll(filepath.Dir(p), 0o700) != nil {
		return ""
	}
	l, err := net.Listen("unix", p+"."+strconv.Itoa(os.Getpid()))
	if err != nil {
		return ""
	}
	l.Close()
	return p
}

func joinShared(p string) []string {
	return []string{"-o", "ControlMaster=no", "-o", `ControlPath="` + p + `"`}
}

func sharedLog(p string) string { return p + ".log" }

const sharedLockWait = 10 * time.Second

func startShared(ctx context.Context, p string, args []string) (shared, ok bool) {
	if muxAlive(p) {
		return true, true
	}
	unlock, locked := lockShared(ctx, p, sharedLockWait)
	if !locked {
		return false, true
	}
	defer unlock()
	if muxAlive(p) {
		return true, true
	}
	log := sharedLog(p)
	os.WriteFile(log, nil, 0o600)
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-E", log, "-f", "-N", "-o", "ControlMaster=auto", "-o", `ControlPath="` + p + `"`, "-o", "ControlPersist=60",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"}, args...)...)
	cmd.Env = append(os.Environ(), proxyLog+"="+log)
	detach(cmd)
	return true, cmd.Run() == nil
}

func muxAlive(p string) bool {
	return exec.Command("ssh", "-o", `ControlPath="`+p+`"`, "-O", "check", "trajrl").Run() == nil
}

func closeShared(args []string) {
	if runtime.GOOS == "windows" {
		return
	}
	c, err := loadConfig()
	if err != nil || c.Domain == "" {
		return
	}
	for _, a := range args {
		if !ownerkey.ValidName(a) {
			continue
		}
		host := a + "." + c.Domain
		ps, _ := filepath.Glob(muxPrefix(host) + "-*")
		for _, p := range ps {
			if exec.Command("ssh", "-o", `ControlPath="`+p+`"`, "-O", "stop", host).Run() != nil {
				os.Remove(p)
			}
		}
	}
}
