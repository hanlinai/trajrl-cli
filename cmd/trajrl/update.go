package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
)

const defaultReleaseBase = "https://github.com/hanlinai/trajrl-cli/releases/latest/download"

const windowsInstall = "irm https://trajrl.com/trajrl/install.ps1 | iex"

var releaseDir = regexp.MustCompile(`/v(\d+\.\d+\.\d+)/SHA256SUMS$`)

var errCannotWrite = errors.New("cannot write")

func init() { handlers["update"] = updateCmd }

func releaseBase() string {
	if b := os.Getenv("TRAJRL_BASE_URL"); b != "" {
		return strings.TrimRight(b, "/")
	}
	return defaultReleaseBase
}

func latestRelease(timeout time.Duration) (ver, dirURL string, err error) {
	c := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u := releaseBase() + "/SHA256SUMS"
	resp, err := c.Head(u)
	if err != nil {
		return "", "", err
	}
	resp.Body.Close()
	loc := u
	switch {
	case resp.StatusCode/100 == 3:
		l, err := resp.Location()
		if err != nil {
			return "", "", err
		}
		loc = l.String()
	case resp.StatusCode != http.StatusOK:
		return "", "", fmt.Errorf("%s: %s", u, resp.Status)
	}
	m := releaseDir.FindStringSubmatch(loc)
	if m == nil {
		return "", "", fmt.Errorf("%s names no release version (.../vX.Y.Z/SHA256SUMS)", loc)
	}
	return m[1], strings.TrimSuffix(loc, "SHA256SUMS"), nil
}

func newerVersion(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func releaseAsset() string {
	n := prog + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	return n
}

func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func download(c *http.Client, u string, w io.Writer) error {
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

func updateTo(exe, ver, dirURL string, timeout time.Duration) error {
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".trajrl.new.*")
	if err != nil {
		return fmt.Errorf("%w %s", errCannotWrite, filepath.Dir(exe))
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	c := &http.Client{Timeout: timeout}
	name := releaseAsset()
	var sums bytes.Buffer
	if err := download(c, dirURL+"SHA256SUMS", &sums); err != nil {
		return err
	}
	want := ""
	sc := bufio.NewScanner(&sums)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && (f[1] == name || f[1] == "*"+name) {
			want = strings.ToLower(f[0])
		}
	}
	if _, err := hex.DecodeString(want); err != nil || len(want) != 64 {
		return fmt.Errorf("SHA256SUMS of %s has no valid SHA-256 for %s: nothing was replaced", ver, name)
	}
	h := sha256.New()
	if err := download(c, dirURL+name, io.MultiWriter(tmp, h)); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s %s: SHA256SUMS says %s, the download is %s; nothing was replaced", name, ver, want, got)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), exe)
}

func devBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return true
	}
	return !slices.Contains(bi.Settings, debug.BuildSetting{Key: "-trimpath", Value: "true"}) ||
		slices.ContainsFunc(bi.Settings, func(s debug.BuildSetting) bool { return s.Key == "vcs.revision" || s.Key == "-tags" })
}

func autoUpdate(args []string) {
	if os.Getenv("TRAJRL_UPDATED") != "" {
		os.Unsetenv("TRAJRL_UPDATED")
		return
	}
	if os.Getenv("TRAJRL_NO_UPDATE") != "" || os.Getenv("TRAJRL_NO_AUTO_UPDATE") != "" || devBuild() || len(args) == 0 ||
		slices.Contains([]string{"update", "version", "help", "proxy", "-h", "-help", "--help", "-version", "--version"}, args[0]) {
		return
	}
	state := filepath.Join(dir(), "update-check")
	if fi, err := os.Stat(state); err == nil && time.Since(fi.ModTime()) < time.Hour {
		return
	}
	now := time.Now()
	if os.MkdirAll(dir(), 0o700) == nil && os.WriteFile(state, nil, 0o600) == nil {
		os.Chtimes(state, now, now)
	}
	ver, dirURL, err := latestRelease(3 * time.Second)
	if err != nil || !newerVersion(ver, version) {
		return
	}
	if runtime.GOOS == "windows" {
		fmt.Fprintf(os.Stderr, "%s %s is out (this is %s): update with %s\n", prog, ver, version, windowsInstall)
		return
	}
	exe, err := executable()
	if err == nil && packaged(exe) {
		fmt.Fprintf(os.Stderr, "%s %s is out (this is %s); %s came from a package manager: update it there\n", prog, ver, version, exe)
		return
	}
	if err == nil {
		err = updateTo(exe, ver, dirURL, time.Minute)
	}
	if errors.Is(err, errCannotWrite) {
		fmt.Fprintf(os.Stderr, "%s %s is out (this is %s), but %s is not writable: update with sudo %s update\n", prog, ver, version, filepath.Dir(exe), exe)
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: could not update to %s (%v); run %s update to try again\n", prog, ver, err, prog)
		return
	}
	fmt.Fprintf(os.Stderr, "%s updated %s → %s\n", prog, version, ver)
	syscall.Exec(exe, os.Args, append(os.Environ(), "TRAJRL_UPDATED="+version))
}

func packaged(exe string) bool {
	return strings.HasPrefix(exe, "/usr/bin/") || strings.HasPrefix(exe, "/nix/store/") || strings.Contains(exe, "/Cellar/")
}

func updateCmd(args []string) int {
	asJSON := len(args) == 2 && clierr.IsJSONFlag(args[1])
	if len(args) > 1 && !asJSON {
		return fail(clierr.Usage, "usage: %s update [--json]", prog)
	}
	ver, dirURL, err := latestRelease(30 * time.Second)
	if err != nil {
		return fail(clierr.Failed, "could not find the latest release: %v", err)
	}
	res := struct {
		Version string `json:"version"`
		Latest  string `json:"latest"`
		Updated bool   `json:"updated"`
		Path    string `json:"path,omitempty"`
	}{Version: version, Latest: ver}
	if newerVersion(ver, version) {
		if runtime.GOOS == "windows" {
			return failNext(clierr.Failed, windowsInstall, "%s %s is out (this is %s): on Windows, update with %s", prog, ver, version, windowsInstall)
		}
		exe, err := executable()
		if err != nil {
			return fail(clierr.Failed, "could not find this program's file: %v", err)
		}
		if packaged(exe) {
			return fail(clierr.Failed, "%s %s is out (this is %s); %s came from a package manager: update it there", prog, ver, version, exe)
		}
		err = updateTo(exe, ver, dirURL, 5*time.Minute)
		if errors.Is(err, errCannotWrite) {
			return failNext(clierr.Failed, "sudo "+exe+" update", "cannot write %s: run sudo %s update", filepath.Dir(exe), exe)
		}
		if err != nil {
			return fail(clierr.Failed, "could not update to %s: %v", ver, err)
		}
		res.Updated, res.Path = true, exe
	}
	if asJSON {
		return printJSON(res)
	}
	switch {
	case res.Updated:
		fmt.Printf("%s updated %s → %s (%s)\n", prog, version, ver, res.Path)
	case ver == version:
		fmt.Printf("%s %s is the latest release\n", prog, version)
	default:
		fmt.Printf("%s %s is newer than the latest release, %s: nothing to update\n", prog, version, ver)
	}
	return 0
}
