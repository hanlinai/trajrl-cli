package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// The command sees exactly the variables it was given and the input it was given, and the value of a variable
// given by name alone is in no command line.
func TestPBTExecEnvironment(t *testing.T) {
	needPrograms(t, "sh", "bash", "setsid", "base64", "python3")
	const show = `import os,sys,json
b=lambda x:list(os.fsencode(x))
sys.stdout.write(json.dumps({"env":[[b(k),b(v)] for k,v in os.environ.items()],"in":list(sys.stdin.buffer.read())}))`
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	names := rapid.OneOf(rapid.SampledFrom([]string{"PATH", "HOME", "IFS", "d", "o", "e", "p", "c", "v", "g", "x", "s", "UID", "RANDOM", "SHLVL", "_", "LC_ALL", "TRAJRL_DIR", "ENV_1"}), rapid.StringMatching(`[A-Za-z_][A-Za-z0-9_]{0,6}`))
	texts := rapid.OneOf(rapid.StringMatching(`[ -~\n\t]{0,20}`), rapid.String(), rapid.SampledFrom([]string{"", "\n", "a\n\n", "'", "$(id)", "\xff\xfe", "."}))
	rapid.Check(t, func(rt *rapid.T) {
		var env envList
		want, vals, secrets := map[string]string{}, map[string]string{}, []string{}
		for i := range rapid.IntRange(0, 5).Draw(rt, "n") {
			k, v := names.Draw(rt, "name"), strings.ReplaceAll(texts.Draw(rt, "value"), "\x00", "")
			if k == "LD_PRELOAD" {
				continue
			}
			if rapid.Bool().Draw(rt, "bare") {
				v = fmt.Sprintf("s3cr3t-%d-", i) + v
				vals[k] = v
				if !shellsOwn.MatchString(k) {
					secrets = append(secrets, v)
				}
				if err := env.Set(k); err != nil {
					rt.Fatal(err)
				}
				want[k] = v
			} else {
				if err := env.Set(k + "=" + v); err != nil {
					rt.Fatal(err)
				}
				want[k] = v
			}
		}
		for _, kv := range env {
			if !strings.Contains(kv, "=") {
				vals[kv] = want[kv]
			}
		}
		given, _ := json.Marshal(map[string]string{})
		got, err := namedValues(env, string(given), func(k string) (string, bool) { v, ok := vals[k]; return v, ok })
		if err != nil {
			rt.Fatal(err)
		}
		stdin := []byte(texts.Draw(rt, "stdin"))
		script, head := execScript("", env, got, []string{python, "-I", "-S", "-c", show}, 30)
		for _, s := range secrets {
			if strings.Contains(script, s) || strings.Contains(script, shq(s)) {
				rt.Fatalf("a value is in the command line: %q", s)
			}
		}
		cmd := exec.Command(rapid.SampledFrom([]string{"sh", "bash"}).Draw(rt, "shell"), "-c", script)
		in, err := headThen(head, bytes.NewReader(stdin))
		if err != nil {
			rt.Fatal(err)
		}
		defer in.Close()
		cmd.Stdin = in
		var errb bytes.Buffer
		cmd.Stderr = &errb
		out, err := cmd.Output()
		if err != nil {
			rt.Fatalf("%v %s", err, errb.String())
		}
		var r struct {
			Env [][2][]int
			In  []int
		}
		if err := json.Unmarshal(out, &r); err != nil {
			rt.Fatal(err)
		}
		text := func(b []int) string {
			s := make([]byte, len(b))
			for i, x := range b {
				s[i] = byte(x)
			}
			return string(s)
		}
		seen := map[string]string{}
		for _, kv := range r.Env {
			seen[text(kv[0])] = text(kv[1])
		}
		for k, v := range want {
			if seen[k] != v {
				rt.Fatalf("%s is %q in the command, not %q", k, seen[k], v)
			}
		}
		for k := range seen {
			if strings.HasPrefix(k, "_trajrl") && !slices.Contains(env, k) {
				rt.Fatalf("the command also got %s", k)
			}
		}
		if text(r.In) != string(stdin) || errb.Len() != 0 {
			rt.Fatalf("stdin %q, not %q; stderr %q", text(r.In), stdin, errb.String())
		}
	})
}

// The end of the command ends exec, whoever still holds its standard input open.
func TestPBTExecEndsWithItsCommand(t *testing.T) {
	needPrograms(t, "sh", "setsid", "base64")
	rapid.Check(t, func(rt *rapid.T) {
		v, first := rapid.StringMatching(`[ -~]{0,20}`).Draw(rt, "value"), rapid.StringMatching(`[a-z]{1,9}`).Draw(rt, "first line")
		script, head := execScript("", envList{"X"}, map[string]string{"X": v}, []string{"sh", "-c", `read l; printf '%s|%s' "$X" "$l"`}, 30)
		held, holder := io.Pipe()
		defer holder.Close()
		go io.WriteString(holder, first+"\n")
		in, err := headThen(head, held)
		if err != nil {
			rt.Fatal(err)
		}
		defer in.Close()
		cmd := exec.Command("sh", "-c", script)
		cmd.Stdin = in
		type ended struct {
			out []byte
			err error
		}
		done := make(chan ended, 1)
		go func() { out, err := cmd.Output(); done <- ended{out, err} }()
		select {
		case e := <-done:
			if e.err != nil || string(e.out) != v+"|"+first {
				rt.Fatalf("%q %v", e.out, e.err)
			}
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
			rt.Fatal("still waiting for the end of standard input")
		}
	})
}
