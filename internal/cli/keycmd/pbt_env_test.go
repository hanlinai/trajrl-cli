package keycmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func pbtPamEnvLine(line string) (string, string, bool) {
	key := strings.TrimLeft(line, " \t")
	if key == "" || key[0] == '#' {
		return "", "", false
	}
	key = strings.TrimPrefix(key, "export ")
	if i := strings.IndexAny(key, "#\n"); i >= 0 {
		key = key[:i]
	}
	key = strings.TrimRight(key, " \t")
	k, v, ok := strings.Cut(key, "=")
	if !ok {
		return "", "", false
	}
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		v = v[1:]
		if len(v) > 0 && v[len(v)-1] == q {
			v = v[:len(v)-1]
		}
	}
	return k, v, true
}

func pbtSystemdEnv(line string) (map[string]string, bool) {
	out := map[string]string{}
	rest := strings.TrimPrefix(line, "DefaultEnvironment=")
	for rest != "" {
		if rest[0] == ' ' {
			rest = rest[1:]
			continue
		}
		if rest[0] != '"' {
			return nil, false
		}
		end := strings.IndexByte(rest[1:], '"')
		if end < 0 {
			return nil, false
		}
		word := rest[1 : 1+end]
		rest = rest[2+end:]
		var b strings.Builder
		drop := false
		for i := 0; i < len(word); i++ {
			if word[i] != '%' {
				b.WriteByte(word[i])
				continue
			}
			if i+1 < len(word) && word[i+1] == '%' {
				b.WriteByte('%')
				i++
				continue
			}
			drop = true
		}
		if drop {
			continue
		}
		k, v, _ := strings.Cut(b.String(), "=")
		out[k] = v
	}
	return out, true
}

func pbtEnvArgs() *rapid.Generator[[]string] {
	return rapid.Custom(func(rt *rapid.T) []string {
		var out []string
		seen := map[string]bool{}
		for range rapid.IntRange(1, 6).Draw(rt, "n") {
			k := rapid.StringMatching(`[A-Za-z_][A-Za-z0-9_]{0,8}`).Draw(rt, "k")
			if seen[k] {
				continue
			}
			seen[k] = true
			v := rapid.OneOf(
				rapid.StringMatching(`[ -~]{0,16}`),
				rapid.SampledFrom([]string{"", " ", "SBXKEY_ENV", "a#b", "#", "'", "a b", " lead", "trail ", "%h", "%%", "a%2Fb", "100%", "a=b", "~", "*", "a;b", "x'y'z", "'q'", envEndMarker}),
			).Draw(rt, "v")
			out = append(out, k+"="+v)
		}
		return out
	})
}

func TestPBTEnvValueReachesEveryReader(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		pairs, err := parseEnv(pbtEnvArgs().Draw(rt, "env"))
		if err != nil {
			rt.Skip()
		}
		for _, line := range strings.Split(strings.TrimSuffix(envFileText(pairs), "\n"), "\n") {
			k, v, ok := pbtPamEnvLine(line)
			i := 0
			for i < len(pairs) && pairs[i][0] != k {
				i++
			}
			if !ok || i == len(pairs) || pairs[i][1] != v {
				rt.Fatalf("pam_env reads %q as %q=%q (ok %v); given %q", line, k, v, ok, pairs)
			}
		}
		drop := strings.Split(envDropInText(pairs), "\n")
		got, ok := pbtSystemdEnv(drop[1])
		if !ok || len(got) != len(pairs) {
			rt.Fatalf("systemd reads %q as %q (ok %v); given %q", drop[1], got, ok, pairs)
		}
		for _, p := range pairs {
			if v, set := got[p[0]]; !set || v != p[1] {
				rt.Fatalf("systemd gives %s=%q (set %v), given %q", p[0], v, set, p[1])
			}
		}
		owner := "#!/bin/sh\n"
		want := ""
		for _, p := range pairs {
			owner += "printf '%s\\0' \"$" + p[0] + "\"\n"
			want += p[1] + "\x00"
		}
		s := withEnv("", pairs, owner)
		s = strings.ReplaceAll(s, envDropIn[:strings.LastIndexByte(envDropIn, '/')], filepath.Join(dir, "d"))
		s = strings.ReplaceAll(s, envFile, filepath.Join(dir, "environment"))
		s = strings.ReplaceAll(s, envOwnerScript, filepath.Join(dir, "setup.owner"))
		s = strings.Replace(s, "timeout 120 systemctl daemon-reexec", "true", 1)
		os.Remove(filepath.Join(dir, "environment"))
		script := filepath.Join(dir, "setup")
		if err := os.WriteFile(script, []byte(s), 0o700); err != nil {
			rt.Fatal(err)
		}
		cmd := exec.Command(script)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.Output()
		if err != nil || string(out) != want {
			rt.Fatalf("the owner's script saw %q (%v), want %q", out, err, want)
		}
	})
}

// An owner's script finds root's HOME, USER and the agents' PATH, as a login does, unless -env says otherwise; and it
// is the script that was given.
func TestPBTASetupScriptHasALoginsEnvironment(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	rapid.Check(t, func(rt *rapid.T) {
		dir := t.TempDir()
		name := rapid.SampledFrom([]string{"", "web"}).Draw(rt, "name")
		var pairs [][2]string
		if home := rapid.SampledFrom([]string{"", "/srv"}).Draw(rt, "HOME given"); home != "" {
			pairs = append(pairs, [2]string{"HOME", home})
		} else if name == "" {
			pairs = append(pairs, [2]string{"A", "b"})
		}
		s := withEnv(name, pairs, "#!/bin/sh\necho \"$HOME $USER $PATH\"\nexit 3\n")
		for from, to := range map[string]string{envDropIn[:strings.LastIndexByte(envDropIn, '/')]: "d", envFile: "environment", envOwnerScript: "setup.owner", "/etc/profile.d/agents.sh": "agents.sh"} {
			s = strings.ReplaceAll(s, from, filepath.Join(dir, to))
		}
		s = strings.Replace(s, "timeout 120 systemctl daemon-reexec", "true", 1)
		s = strings.Replace(s, "hostnamectl set-hostname", "false", 1)
		if err := os.WriteFile(filepath.Join(dir, "agents.sh"), []byte("PATH=$HOME/agents:$PATH\nexport PATH\n"), 0o600); err != nil {
			rt.Fatal(err)
		}
		script := filepath.Join(dir, "setup")
		if err := os.WriteFile(script, []byte(s), 0o700); err != nil {
			rt.Fatal(err)
		}
		cmd := exec.Command(script)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.Output()
		home := "/root"
		if len(pairs) > 0 && pairs[0][0] == "HOME" {
			home = "/srv"
		}
		if want := home + " root /root/agents:" + os.Getenv("PATH") + "\n"; string(out) != want || cmd.ProcessState.ExitCode() != 3 {
			rt.Fatalf("the script saw %q and ended with %v, want %q and 3", out, err, want)
		}
	})
}
