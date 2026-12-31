package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/sbxapi"
)

const execGrace = 30 * time.Second

// vars, not consts: prog is the name the program was started by (main.go)
var (
	execUsage = "usage: " + prog + " exec [-cwd DIR] [-env K[=V]]... [-timeout S] [-stdin] [--json] [NAME] -- COMMAND [ARG...]"
	cpUsage   = "usage: " + prog + " cp [-mode OCTAL] [--json] LOCAL [NAME]:/PATH | [NAME]:/PATH LOCAL"
)

// execEnvVar holds the values of `-e NAME` as one JSON object, for a caller whose variables must not become trajrl's own.
const execEnvVar = "TRAJRL_EXEC_ENV"

var (
	envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// a shell keeps these for itself; none is a secret, so env(1) sets them
	shellsOwn = regexp.MustCompile(`^(_|E?UID|PPID|GROUPS|SHLVL|SHELLOPTS|BASH.*|S?RANDOM|SECONDS|LINENO|HISTCMD|EPOCH.*|FUNCNAME|DIRSTACK)$`)
)

type envList []string

func (e *envList) String() string { return "" }

func (e *envList) Set(v string) error {
	k, _, ok := strings.Cut(v, "=")
	if k == "" || strings.ContainsRune(v, 0) {
		return errors.New("give NAME=VALUE, or NAME to take its value from this program's environment")
	}
	if !ok && !envName.MatchString(k) {
		return errors.New("a NAME without a value is letters, digits and _, and does not start with a digit")
	}
	*e = append(*e, v)
	return nil
}

func namedValues(names envList, given string, lookup func(string) (string, bool)) (map[string]string, error) {
	var from map[string]string
	if given != "" && json.Unmarshal([]byte(given), &from) != nil {
		return nil, errors.New(execEnvVar + " is not a JSON object of strings")
	}
	vals := map[string]string{}
	for _, k := range names {
		if strings.Contains(k, "=") {
			continue
		}
		v, ok := from[k]
		if !ok {
			v, ok = lookup(k)
		}
		if !ok {
			return nil, fmt.Errorf("-e %s: %s is not set in this program's environment", k, k)
		}
		if strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("-e %s: the value has a NUL byte", k)
		}
		vals[k] = v
	}
	return vals, nil
}

// envScript returns shell text that reads the values of the bare names from standard input, text that sets them, the
// words for env(1), and the lines to read: those values are in no command line, here or in the sandbox.
func envScript(env envList, vals map[string]string) (read, set, words, head string) {
	last := map[string]int{}
	for i, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		last[k] = i
	}
	for i, kv := range env {
		k, _, given := strings.Cut(kv, "=")
		switch {
		case last[k] != i:
		case given:
			words += " " + shq(kv)
		case shellsOwn.MatchString(k):
			words += " " + shq(k+"="+vals[k])
		default:
			v := fmt.Sprintf("_trajrl_exec_%d", i)
			read += fmt.Sprintf(`IFS= read -r %s && %[1]s=$(printf %%s "$%[1]s" | base64 -d && echo .) || exit 1; `, v)
			set += fmt.Sprintf(`export %s="${%s%%.}" 2>/dev/null; `, k, v)
			head += base64.StdEncoding.EncodeToString([]byte(vals[k])) + "\n"
		}
	}
	return read, set, words, head
}

func execScript(cwd string, env envList, vals map[string]string, argv []string, timeout int) (script, head string) {
	read, set, words, head := envScript(env, vals)
	var b strings.Builder
	if cwd != "" {
		b.WriteString("cd -- " + shq(cwd) + " || exit 1; ")
	}
	b.WriteString(read + `if [ -r /etc/profile.d/agents.sh ]; then . /etc/profile.d/agents.sh; fi; ` + `exec 3>&2 4<&0 2>/dev/null; d=$(mktemp -d) && mkfifo "$d/o" "$d/e" || exit 1; cat "$d/o" 3>&- 4<&- & o=$!; cat "$d/e" >&3 3>&- 4<&- & e=$!; `)
	run := "env --" + words + ` "$(command -v setsid)" --`
	if set != "" {
		run = `_trajrl_env=$(command -v env); _trajrl_sid=$(command -v setsid); (` + set + `exec "$_trajrl_env" --` + words + ` "$_trajrl_sid" --`
	}
	b.WriteString(run)
	for _, a := range argv {
		b.WriteString(" " + shq(a))
	}
	if set != "" {
		b.WriteString(")")
	}
	after := func(secs int, then string) string {
		return fmt.Sprintf(`(trap 'kill $s; exit' TERM; sleep %d & s=$!; wait $s; %s) >/dev/null 2>&1 </dev/null 3>&- &`, secs, then)
	}
	fmt.Fprintf(&b, ` <&4 >"$d/o" 2>"$d/e" 3>&- 4<&- & p=$!; exec 4<&-; %s w=$!; wait $p; c=$?; kill $w; %s k=$!; wait $o $e; kill $k; rm -rf "$d"; exit $c`,
		after(timeout, "kill -KILL -$p"), after(2, `for f in /proc/[0-9]*/fd/*; do case $f in /proc/$o/*|/proc/$e/*) continue;; esac; if [ "$f" -ef "$d/o" ] || [ "$f" -ef "$d/e" ]; then kill $o $e; break; fi; done`))
	return b.String(), head
}

// headThen gives a file, not only a reader: ssh reads a file itself, so the end of the command does not wait for the
// end of rest.
func headThen(head string, rest io.Reader) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	go func() {
		defer w.Close()
		if _, err := io.WriteString(w, head); err == nil {
			io.Copy(w, rest)
		}
	}()
	return r, nil
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func cmdFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(prog+" "+name, flag.ContinueOnError)
	if jsonMode {
		fs.SetOutput(io.Discard)
	}
	fs.String("i", "", "your SSH private key (remembered; default: the one trajrl setup saved)")
	return fs
}

func parseAround(fs *flag.FlagSet, args []string) (pos, tail []string, err error) {
	for {
		if len(args) > 0 && args[0] == "--" {
			return pos, args[1:], nil
		}
		if err := fs.Parse(args); err != nil {
			return nil, nil, err
		}
		if n := len(args) - len(fs.Args()); n > 0 && args[n-1] == "--" {
			return pos, fs.Args(), nil
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func flagError(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if jsonMode {
		return fail(clierr.Usage, "%v", err)
	}
	return clierr.Usage
}

func failErr(def int, err error) int {
	return fail(clierr.Code(err, def), "%v", err)
}

func sandboxConfig(name string, args []string) (*config, int) {
	if !ownerkey.ValidName(name) {
		return nil, fail(clierr.Usage, "%q is not a sandbox name", name)
	}
	c, err := loadConfig()
	if err != nil {
		return nil, fail(clierr.Transport, "%v", err)
	}
	if err := needAccessKey(c, args); err != nil {
		return nil, fail(clierr.Transport, "%v", err)
	}
	return c, 0
}

func nextStep(c *config, name string, cause error) error {
	out, said, err := entryOutputWithin(c, 15*time.Second, "show", name, "--json")
	if err != nil {
		if err != errNoAnswer && strings.Contains(strings.ToLower(said), "not found") {
			if _, shared := sharedHostKey(c, name); shared {
				return fmt.Errorf("%s is a sandbox shared with you, and the entry point did not carry the connection: it may be stopped, or no longer shared with you; ask its owner", name)
			}
			return fmt.Errorf("sandbox %q: not found in your account: %s ls lists yours", name, prog)
		}
		return cause
	}
	var v struct {
		State string `json:"state"`
	}
	json.Unmarshal(out, &v)
	switch {
	case v.State == stateWaitingForKey:
		return clierr.With(clierr.NeedsOwner, fmt.Errorf("%s waits for its owner's key: run %s unlock %s", name, prog, name))
	case v.State == "starting":
		return fmt.Errorf("%s is starting: run %s wait %s, then again", name, prog, name)
	case v.State != "" && v.State != "running":
		return fmt.Errorf("%s is %s: run %s start %s", name, v.State, prog, name)
	}
	if st, err := ownerState(); err == nil {
		if r := st.ByName(name); r != nil && r.SSHHostKey != "" && r.Policy == "" {
			return noQuote(name)
		}
	}
	return cause
}

func inSandbox(ctx context.Context, c *config, name, script string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	log, err := os.CreateTemp("", "trajrl-ssh-")
	if err != nil {
		return 0, err
	}
	log.Close()
	defer os.Remove(log.Name())
	os.Setenv(proxyQuiet, "1")
	os.Setenv(proxyLog, log.Name())
	if by, ok := ctx.Deadline(); ok {
		os.Setenv(proxyBy, by.Add(-5*time.Second).Format(time.RFC3339Nano))
	}
	var mux string
	code, err := sandboxSSHContext(ctx, c, name, &mux, []string{"-E", log.Name(), "-T"}, []string{script}, stdin, stdout, stderr)
	if err != nil {
		if c.Domain == "" {
			return 0, err
		}
		return 0, nextStep(c, name, err)
	}
	if ctx.Err() != nil {
		return 0, clierr.With(clierr.Transport, ctx.Err())
	}
	if code < 0 {
		err := nextStep(c, name, fmt.Errorf("ssh to %s was killed before it got the exit status", name))
		return 0, clierr.With(clierr.Code(err, clierr.Transport), err)
	}
	if code == 255 {
		msg := sshSaid(log.Name(), stderr)
		if strings.TrimSpace(msg) == "" && mux != "" && muxSaid(log.Name()).lost(mux) {
			if msg = sshSaid(sharedLog(mux), stderr); strings.TrimSpace(msg) == "" {
				msg = "the connection closed"
			}
		}
		if strings.TrimSpace(msg) != "" {
			err := nextStep(c, name, fmt.Errorf("ssh to %s%s", name, said(msg)))
			return 0, clierr.With(clierr.Code(err, clierr.Transport), err)
		}
	}
	return code, nil
}

// isProxyLine reports whether a line of ssh's log is the proxy's own. The proxy is a second process and names
// itself as it was started (proxy.go), which need not be this process's name: either name is the program's.
func isProxyLine(l string) bool {
	for _, name := range progNames {
		if strings.HasPrefix(l, name+" proxy: ") {
			return true
		}
	}
	return false
}

func sshSaid(log string, stderr io.Writer) string {
	b, _ := os.ReadFile(log)
	var msg, proxy string
	for _, l := range strings.SplitAfter(string(b), "\n") {
		switch {
		case isProxyLine(l):
			io.WriteString(stderr, l)
			proxy += l
		case !strings.Contains(l, "disabling multiplexing") && !strings.Contains(l, "session request failed") && !strings.HasPrefix(l, "debug"):
			msg += l
		}
	}
	return msg + proxy
}

type jsonLines struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (j *jsonLines) put(l sbxapi.Line) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.enc.Encode(l)
}

type lineWriter struct {
	j      *jsonLines
	stderr bool
}

func (w lineWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	l := sbxapi.Line{Stdout: append([]byte(nil), p...)}
	if w.stderr {
		l = sbxapi.Line{Stderr: l.Stdout}
	}
	w.j.put(l)
	return len(p), nil
}

func execCmd(args []string) int {
	fs := cmdFlags("exec")
	var env envList
	fs.Var(&env, "env", "an environment variable NAME=VALUE, or NAME to take the value from this program's environment, so that it is in no command line (repeat)")
	fs.Var(&env, "e", "the same as -env")
	cwd := fs.String("cwd", "", "working directory (default /root)")
	timeout := fs.Int("timeout", 60, fmt.Sprintf("seconds the command may run, at most %d; then it and its children are killed (exit 137)", sbxapi.MaxTimeout))
	stdin := fs.Bool("stdin", false, "send this program's standard input to the command (default: none)")
	fs.Bool("json", false, `print the command's output as NDJSON on stdout: {"stdout": BASE64}, {"stderr": BASE64}, {"error": TEXT} if it ran out of time, last {"exit_code": N}`)
	pos, argv, err := parseAround(fs, args[1:])
	if err != nil {
		return flagError(err)
	}
	if len(pos) == 0 && len(argv) > 0 {
		pos = []string{currentOrExit()}
	}
	if len(pos) != 1 || len(argv) == 0 {
		return fail(clierr.Usage, "%s", execUsage)
	}
	if *timeout < 1 || *timeout > sbxapi.MaxTimeout {
		return fail(clierr.Usage, "-timeout must be between 1 and %d", sbxapi.MaxTimeout)
	}
	name := pos[0]
	c, code := sandboxConfig(name, args)
	if c == nil {
		return code
	}
	vals, err := namedValues(env, os.Getenv(execEnvVar), os.LookupEnv)
	if err != nil {
		return fail(clierr.Usage, "%v", err)
	}
	os.Unsetenv(execEnvVar)
	script, head := execScript(*cwd, env, vals, argv, *timeout)
	var in io.Reader
	if *stdin {
		in = os.Stdin
	}
	if head != "" {
		in = strings.NewReader(head)
		if *stdin {
			if in, err = headThen(head, os.Stdin); err != nil {
				return fail(clierr.Failed, "%v", err)
			}
		}
	}
	var stdout, stderr io.Writer = os.Stdout, os.Stderr
	var lines *jsonLines
	if jsonMode {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		lines = &jsonLines{enc: enc}
		stdout, stderr = lineWriter{lines, false}, lineWriter{lines, true}
	}
	limit := time.Duration(*timeout) * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), limit+execGrace)
	defer cancel()
	t0 := time.Now()
	code, err = inSandbox(ctx, c, name, script, in, stdout, stderr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = clierr.With(clierr.Transport, fmt.Errorf("%s gave no exit code within %s of the command's time limit", name, execGrace))
		}
		return failErr(clierr.Failed, err)
	}
	var timedOut string
	if code == 137 && time.Since(t0) >= limit {
		timedOut = fmt.Sprintf("timed out after %s; the process group was killed. For longer, give -timeout N (at most %d) or run it with %s ssh %s -- COMMAND", limit, sbxapi.MaxTimeout, prog, name)
		if *timeout == sbxapi.MaxTimeout {
			timedOut = fmt.Sprintf("timed out after %s, the most -timeout allows; the process group was killed. For longer, run it with %s ssh %s -- COMMAND", limit, prog, name)
		}
	}
	if lines != nil {
		if timedOut != "" {
			lines.put(sbxapi.Line{Error: timedOut})
		}
		lines.put(sbxapi.Line{ExitCode: &code})
	} else if timedOut != "" {
		fmt.Fprintf(os.Stderr, "%s: %s\n", prog, timedOut)
	}
	return code
}

type counter struct {
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

type cpResult struct {
	Direction string `json:"direction"`
	Path      string `json:"path"`
	Bytes     int64  `json:"bytes"`
}

func cpRemote(s string) (string, string, bool) {
	n, p, ok := strings.Cut(s, ":")
	if !ok || !strings.HasPrefix(p, "/") {
		return "", "", false
	}
	return n, path.Clean(p), true
}

func cpPlan(a, b, goos string) (in bool, name, p, local string, ok bool) {
	an, ap, aok := cpRemote(a)
	bn, bp, bok := cpRemote(b)
	drive := goos == "windows" && len(bn) == 1 && (bn[0]|0x20 >= 'a' && bn[0]|0x20 <= 'z')
	switch {
	case bok && !(aok && drive):
		if strings.HasSuffix(b, "/") {
			bp = strings.TrimSuffix(bp, "/") + "/"
		}
		return true, bn, bp, a, true
	case aok:
		return false, an, ap, b, true
	}
	return false, "", "", "", false
}

func cpFailed(name, p string, code int, errb *bytes.Buffer) int {
	msg := said(errb.String())
	if msg == "" {
		msg = fmt.Sprintf(": exit status %d", code)
	}
	return fail(clierr.Failed, "%s:%s%s", name, p, msg)
}

func cpCmd(args []string) int {
	fs := cmdFlags("cp")
	mode := fs.String("mode", "", "the file's mode in the sandbox, octal (default: the local file's)")
	fs.Bool("json", false, `print {"direction": "in"|"out", "path": PATH, "bytes": N} on stdout`)
	pos, _, err := parseAround(fs, args[1:])
	if err != nil {
		return flagError(err)
	}
	if len(pos) != 2 {
		return fail(clierr.Usage, "%s", cpUsage)
	}
	if jsonMode && pos[1] == "-" {
		return fail(clierr.Usage, "usage: %s cp --json NAME:/PATH LOCAL: with --json, stdout is the result, not the file", prog)
	}
	in, name, p, local, ok := cpPlan(pos[0], pos[1], runtime.GOOS)
	if !ok {
		return fail(clierr.Usage, "one of the two must be NAME:/PATH")
	}
	if name == "" {
		name = currentOrExit()
	}
	if in {
		return cpIn(args, local, name, p, *mode)
	}
	return cpOut(args, name, p, local)
}

func printCp(r cpResult) int {
	if jsonMode {
		return printJSON(r)
	}
	return 0
}

func cpIn(args []string, local, name, p, mode string) int {
	if st, err := os.Stat(local); err == nil && !st.Mode().IsRegular() {
		what := "not a regular file"
		if st.IsDir() {
			what = "a directory"
		}
		return fail(clierr.Failed, "%s is %s: cp copies one file", local, what)
	}
	f, err := os.Open(local)
	if err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	m := uint64(st.Mode().Perm())
	if mode != "" {
		if m, err = strconv.ParseUint(mode, 8, 32); err != nil || m > 0o7777 {
			return fail(clierr.Usage, "-mode %q is not an octal file mode", mode)
		}
	}
	c, code := sandboxConfig(name, args)
	if c == nil {
		return code
	}
	isDir := fmt.Sprintf("is a directory: give the file's path in it, as %s:%s", name, path.Join(p, filepath.Base(local)))
	script := fmt.Sprintf(`set -e; p=%s; if [ -d "$p" ]; then printf '%%s\n' %s >&2; exit 1; fi; d=${p%%/*}; if [ ! -d "${d:-/}" ]; then printf '%%s\n' "the directory ${d:-/} does not exist" >&2; exit 1; fi; t=$(mktemp -- "$d/.trajrl-cp-XXXXXXXXXX"); trap 'rm -f -- "$t"' EXIT; cat > "$t"; n=$(($(wc -c < "$t"))); if [ "$n" -ne %d ]; then rm -f -- "$t"; printf '%%s\n' "received $n bytes, not the file's %d: nothing was replaced" >&2; exit 1; fi; chmod %04o -- "$t"; sync -- "$t"; sha256sum < "$t"; mv -f -- "$t" "$p"; trap - EXIT`, shq(p), shq(isDir), st.Size(), st.Size(), m)
	h, n := sha256.New(), &counter{}
	var out, errb bytes.Buffer
	t0 := time.Now()
	code, err = inSandbox(context.Background(), c, name, script, io.TeeReader(f, io.MultiWriter(h, n)), &out, &errb)
	if err != nil {
		return failErr(clierr.Failed, err)
	}
	if code != 0 {
		return cpFailed(name, p, code, &errb)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if got, _, _ := strings.Cut(strings.TrimSpace(out.String()), " "); got != sum {
		return fail(clierr.Failed, "%s:%s: the sandbox read sha256 %q, %s sent %s", name, p, got, local, sum)
	}
	fmt.Fprintf(os.Stderr, "%s -> %s:%s, %d bytes in %s, sha256 %s\n", local, name, p, n.n, time.Since(t0).Round(time.Millisecond), sum)
	return printCp(cpResult{Direction: "in", Path: p, Bytes: n.n})
}

type modeLine struct {
	w    io.Writer
	head []byte
	done bool
	mode os.FileMode
	ok   bool
}

func (m *modeLine) Write(p []byte) (int, error) {
	n := len(p)
	if !m.done {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			m.head = append(m.head, p...)
			return n, nil
		}
		m.head, m.done, p = append(m.head, p[:i]...), true, p[i+1:]
		if v, err := strconv.ParseUint(string(m.head), 8, 32); err == nil {
			m.mode, m.ok = os.FileMode(v).Perm(), true
		}
	}
	if len(p) > 0 {
		if _, err := m.w.Write(p); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func cpOut(args []string, name, p, local string) int {
	st, err := os.Stat(local)
	if local != "-" && err == nil && st.IsDir() {
		return fail(clierr.Failed, "%s is a directory: give the file's path in it, as %s", local, filepath.Join(local, path.Base(p)))
	}
	keep := err == nil && st.Mode().IsRegular()
	mask := umask()
	c, code := sandboxConfig(name, args)
	if c == nil {
		return code
	}
	var w io.Writer = os.Stdout
	var tmp *os.File
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	if local != "-" {
		var err error
		if tmp, err = os.CreateTemp(dirOf(local), ".trajrl-cp-*"); err != nil {
			return fail(clierr.Failed, "%v", err)
		}
		defer os.Remove(tmp.Name())
		defer tmp.Close()
		w = tmp
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(stop)
		go func() {
			select {
			case s := <-stop:
				sig <- s
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	n := &counter{}
	head := &modeLine{w: io.MultiWriter(w, n)}
	var errb bytes.Buffer
	code, err = inSandbox(ctx, c, name, `printf '%s\n' "$(stat -L -c %a -- `+shq(p)+` 2>/dev/null)"; exec cat -- `+shq(p), nil, head, &errb)
	select {
	case s := <-sig:
		tmp.Close()
		os.Remove(tmp.Name())
		signal.Reset(s)
		if me, err := os.FindProcess(os.Getpid()); err == nil && me.Signal(s) == nil {
			time.Sleep(10 * time.Second)
		}
		return fail(clierr.Failed, "%s: interrupted, nothing was written", local)
	default:
	}
	if err != nil {
		return failErr(clierr.Failed, err)
	}
	if code != 0 {
		return cpFailed(name, p, code, &errb)
	}
	if tmp != nil {
		var old os.FileMode
		if keep {
			old = st.Mode().Perm()
		}
		if err := tmp.Chmod(outMode(keep, old, head.mode, head.ok, mask, runtime.GOOS)); err != nil {
			return fail(clierr.Failed, "%v", err)
		}
		if err := tmp.Close(); err != nil {
			return fail(clierr.Failed, "%v", err)
		}
		if err := os.Rename(tmp.Name(), local); err != nil {
			return fail(clierr.Failed, "%v", err)
		}
		fmt.Fprintf(os.Stderr, "%s:%s -> %s, %d bytes\n", name, p, local, n.n)
	}
	return printCp(cpResult{Direction: "out", Path: p, Bytes: n.n})
}

func outMode(keep bool, old, sent os.FileMode, sentOK bool, mask os.FileMode, goos string) os.FileMode {
	mode := os.FileMode(0o600) &^ mask
	switch {
	case keep:
		mode = old
	case sentOK:
		mode = sent &^ mask
	}
	if goos == "windows" {
		mode |= 0o200
	}
	return mode
}

func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		if i == 0 {
			return p[:1]
		}
		return p[:i]
	}
	return "."
}
