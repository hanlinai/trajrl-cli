package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func newName() string {
	b := make([]byte, 3)
	rand.Read(b)
	return "box-" + hex.EncodeToString(b)
}

func currentFile() (string, string) {
	id, stamp := sessionKey()
	if id == "" {
		return "", ""
	}
	d := filepath.Join(dir(), "current")
	pruneCurrent(d)
	return filepath.Join(d, id), stamp
}

func pruneCurrent(d string) {
	es, _ := os.ReadDir(d)
	for _, e := range es {
		pid, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".new"))
		if err != nil {
			continue
		}
		f := filepath.Join(d, e.Name())
		b, err := os.ReadFile(f)
		if got, _, _ := strings.Cut(string(b), "\n"); err == nil && got != processStamp(pid) {
			os.Remove(f)
		}
	}
}

func setCurrent(name string) {
	f, stamp := currentFile()
	if f == "" || os.MkdirAll(filepath.Dir(f), 0o700) != nil {
		return
	}
	tmp := f + ".new"
	if os.WriteFile(tmp, []byte(stamp+"\n"+name+"\n"), 0o600) == nil {
		os.Rename(tmp, f)
	}
}

func current() string {
	f, stamp := currentFile()
	if f == "" {
		return ""
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return ""
	}
	got, name, _ := strings.Cut(string(b), "\n")
	name = strings.TrimSpace(name)
	if got != stamp || !ownerkey.ValidName(name) {
		return ""
	}
	return name
}

func currentOrExit() string {
	name := current()
	if name == "" {
		os.Exit(noneCurrent())
	}
	fmt.Fprintf(os.Stderr, "using %s (current in this shell)\n", name)
	return name
}

func noneCurrent() int {
	const none = "no sandbox named and none current in this shell"
	names, err := sandboxNames()
	switch {
	case err != nil:
		return failNext(clierr.Usage, prog+" ls", "%s: give its name (see %s ls)", none, prog)
	case len(names) == 0:
		return failNext(clierr.Usage, prog+" new", "%s, and you have none: create one with %s new", none, prog)
	}
	return failNext(clierr.Usage, prog+" ls", "%s: give its name (yours: %s)", none, strings.Join(names, ", "))
}

func sandboxNames() ([]string, error) {
	c, err := loadConfig()
	if err != nil {
		return nil, err
	}
	out, _, err := entryOutputWithin(c, 30*time.Second, "ls", "--json")
	if err != nil {
		return nil, err
	}
	var list []listedSandbox
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, err
	}
	names := make([]string, len(list))
	for i, v := range list {
		names[i] = v.Name
	}
	return names, nil
}
