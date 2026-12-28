package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

// "key replace" (#1157): a disk's keys come from the owner's key and cannot be
// changed, so a new key means a new sandbox. What the owner changed in a
// sandbox is one directory beside docker's, over the platform's base system:
// it is carried whole, but for what makes a sandbox itself, which may have
// leaked with the old disk: the boot counter, the SSH host key, the platform's
// own directory (ID, trusted SSH keys, share links' key and names) and the web
// server's certificates are the new sandbox's.

const (
	replaceMount = `set -e; d=/run/trajrl-replace; mkdir -p $d; mountpoint -q $d || mount /dev/mapper/sbx-root $d; cd $d
` + replaceParts
	replaceParts = `parts="upper var-lib-docker var-lib-containers var-lib-containerd"
count() { echo "$(find $parts -path upper/var/log -prune -o ! -type s -printf x | wc -c) $(find $parts -path upper/var/log -prune -o -type f -printf '%s\n' | awk '{s+=$1} END {printf "%.0f", s}')"; }
`
	replaceBase = `[ ! -e image.digest ] || { echo own-image; exit 0; }
tr ' ' '\n' < /proc/cmdline | sed -n 's/^tdxsandbox.verity=//p'; count`
	replaceQuiet = `own=$(sed -n 's/.*\/\(session-[^/]*\.scope\).*/\1/p' /proc/self/cgroup | head -1)
systemctl list-units --type=service,socket,timer,path,scope --state=active,activating --no-legend --plain | awk '{print $1}' |
	grep -vE '^((ssh|sshd|systemd-.*|dbus|dbus-broker|user-runtime-dir@.*|getty@.*|serial-getty@.*|init)(@.*)?\.(service|socket|scope))$' | grep -vxF "${own:-none}" |
	while read -r u; do systemctl stop "$u" 2>/dev/null || true; done
left=$(for p in /proc/[0-9]*; do
	[ -n "$(tr -d '\0' 2>/dev/null < $p/cmdline)" ] || continue
	case "$(sed -n 's/^0:://p' $p/cgroup 2>/dev/null)" in
	"" | /init.scope | */"${own:-none}" | /system.slice/systemd-* | /system.slice/ssh* | /system.slice/dbus* | /system.slice/*getty*) ;;
	*) cat $p/comm 2>/dev/null || true ;;
	esac
done | sort -u | tr '\n' ' ')
[ -z "$left" ] || { echo "still running: $left" >&2; exit 1; }
journalctl --rotate >/dev/null 2>&1 || true
sync
`
	replaceSend    = `tar -I 'gzip -1' -cS --exclude='upper/var/log/journal/*/system.journal' --exclude='upper/var/log/journal/*/user-*[0-9].journal' --xattrs --xattrs-include='*' --acls --numeric-owner $parts`
	replaceReceive = `rm -rf replace-in; mkdir replace-in; tar -xzpS --xattrs --xattrs-include='*' --acls --numeric-owner -C replace-in; sync; cd replace-in; count`
	replaceSwap    = `[ ! -e replace-out ]; in=replace-in/upper; mkdir -p $in/etc/ssh $in/var/lib
rm -rf $in/etc/ssh/ssh_host_* $in/var/lib/tdx-sandbox $in/var/lib/caddy/.local/share/caddy
cp -a upper/etc/ssh/ssh_host_* $in/etc/ssh/; cp -a upper/var/lib/tdx-sandbox $in/var/lib/
for f in root/.ssh/authorized_keys home/dev/.ssh/authorized_keys; do
	[ -f upper/$f ] && [ -f $in/$f ] && [ ! -L $in/$f ] || continue
	[ "$(grep -c '^# sbx-keys begin' $in/$f)" = "$(grep -c '^# sbx-keys end' $in/$f)" ] || continue
	{ sed '/^# sbx-keys begin/,/^# sbx-keys end/d' $in/$f; sed -n '/^# sbx-keys begin/,/^# sbx-keys end/p' upper/$f; } > replace-keys
	cat replace-keys > $in/$f; rm replace-keys
done
mkdir replace-out; for p in $parts; do mv $p replace-out/; mv replace-in/$p .; done; sync`
	replaceTidy = `rm -rf replace-in replace-out`
)

type replaceOps struct {
	// trajrl runs one of this program's own commands with the key in dir.
	trajrl func(dir string, args ...string) error
	// remote runs script in a sandbox and returns what it prints.
	remote func(name, script string) (string, error)
	// carry runs send in from and gives what it prints to receive in to.
	carry func(from, send, to, receive string) (string, error)
	say   func(format string, a ...any)
}

var errOwnImage = errors.New("it was made from an image of your own, which this does not copy: make a new sandbox from that image under the new key, and copy your data")

type replacement struct {
	name string
	// offer is the machine the new sandbox is made on, disk its disk's size
	// where the offer leaves it open.
	offer string
	disk  int
	// was and dir hold the old key and the new one.
	was, dir string
}

func (r replacement) fresh() string { return r.name + "-new" }
func (r replacement) old() string   { return r.name + "-old" }

// replaceError says what to run next, if it is one command.
type replaceError struct {
	msg, next string
}

func (e replaceError) Error() string { return e.msg }

// what base system a sandbox runs, and how much its owner has in it.
func (r replacement) look(op replaceOps, name string) (base string, bytes float64, err error) {
	out, err := op.remote(name, replaceMount+replaceBase)
	if err != nil {
		return "", 0, err
	}
	f := strings.Fields(out)
	if len(f) == 1 && f[0] == "own-image" {
		return "", 0, errOwnImage
	}
	if len(f) != 3 {
		return "", 0, errors.New("it did not say which base system it runs")
	}
	bytes, err = strconv.ParseFloat(f[2], 64)
	return f[0], bytes, err
}

func (r replacement) run(op replaceOps, base string) error {
	name, fresh, old := r.name, r.fresh(), r.old()
	stop := func(again string, made bool, format string, a ...any) error {
		e := replaceError{msg: fmt.Sprintf(format, a...) + ". " + name + " is still your sandbox under the old key and has lost nothing"}
		if made {
			e.next = prog + " rm " + fresh + " --yes"
			e.msg += fmt.Sprintf("; the unfinished %s can go: %s", fresh, e.next)
		}
		if again != "" {
			e.next = prog + " " + again + " " + name
			e.msg += fmt.Sprintf("; its services were stopped: %s starts them", e.next)
		}
		return e
	}
	op.say("1/5 Making %s under the new key", fresh)
	if err := op.trajrl(r.dir, slices.Concat([]string{"new", fresh, "--offer", r.offer}, r.diskFlag(), []string{"-y"})...); err != nil {
		return stop("", false, "%s was not made: %v (if %s ls shows it, remove it with %s rm %s --yes)", fresh, err, prog, prog, fresh)
	}
	now, _, err := r.look(op, fresh)
	if err != nil {
		return stop("", true, "%s could not be read: %v", fresh, err)
	}
	if now != base {
		return stop("", true, "%s runs an older base system than a new sandbox: run %s restart %s, then this again", name, prog, name)
	}
	op.say("2/5 Stopping %s's services, so that nothing changes while it is copied", name)
	sent, err := op.remote(name, replaceMount+replaceQuiet+"count")
	if err != nil {
		return stop("restart", true, "%s's services could not be stopped: %v", name, err)
	}
	op.say("3/5 Copying it through this machine")
	got, err := op.carry(name, replaceMount+replaceSend, fresh, replaceMount+replaceReceive)
	if err != nil {
		return stop("restart", true, "the copy did not finish: %v", err)
	}
	if strings.TrimSpace(got) != strings.TrimSpace(sent) || strings.TrimSpace(sent) == "" {
		return stop("restart", true, "the copy is not the same (files and bytes: %s there, %s here)", strings.TrimSpace(sent), strings.TrimSpace(got))
	}
	op.say("4/5 Starting %s with it", fresh)
	if _, err := op.remote(fresh, replaceMount+replaceSwap); err != nil {
		return stop("restart", true, "the copy could not be put in place: %v", err)
	}
	if err := op.trajrl(r.dir, "restart", fresh); err != nil {
		return stop("restart", true, "%s did not start with the copy: %v", fresh, err)
	}
	if err := op.trajrl(r.dir, "verify", fresh, "-owner"); err != nil {
		return stop("restart", true, "%s is not verified under the new key: %v", fresh, err)
	}
	if _, err := op.remote(fresh, replaceMount+replaceTidy); err != nil {
		return stop("restart", true, "%s does not answer: %v", fresh, err)
	}
	op.say("5/5 Giving it the name %s, for which both stop", name)
	if err := op.trajrl(r.was, "stop", name); err != nil {
		return stop("restart", true, "%s could not be stopped: %v", name, err)
	}
	if err := op.trajrl(r.dir, "stop", fresh); err != nil {
		return stop("start", true, "%s could not be stopped: %v", fresh, err)
	}
	if err := op.trajrl(r.was, "rename", name, old); err != nil {
		if op.trajrl(r.was, "rename", old, name) != nil {
			err = fmt.Errorf("%w (if %s ls shows %s and no %s, it is that one: %s rename %s %s)", err, prog, old, name, prog, old, name)
		}
		return stop("start", true, "%s could not be renamed: %v", name, err)
	}
	if err := op.trajrl(r.dir, "rename", fresh, name); err != nil {
		if op.trajrl(r.was, "rename", old, name) == nil {
			return stop("start", true, "%s could not be renamed: %v", fresh, err)
		}
		finish := prog + " rename " + fresh + " " + name
		return replaceError{fmt.Sprintf("the copy is complete, but giving it its name failed: %v. If %s ls still shows %s: %s. Then: %s start %s. The old sandbox is %s", err, prog, fresh, finish, prog, name, old), finish}
	}
	if err := op.trajrl(r.dir, "start", name); err != nil {
		again := prog + " start " + name
		return replaceError{fmt.Sprintf("%s is under the new key with everything it had, but did not start: %v. Start it with: %s. The old sandbox is %s", name, err, again, old), again}
	}
	return nil
}

func (r replacement) diskFlag() []string {
	if r.disk == 0 {
		return nil
	}
	return []string{"--disk", fmt.Sprint(r.disk)}
}

type replaceOffer struct {
	ID           string  `json:"id"`
	VCPUs        int     `json:"vcpus"`
	Memory       int     `json:"memory_gib"`
	GPUs         int     `json:"gpus"`
	PerHour      float64 `json:"per_hour"`
	Currency     string  `json:"currency"`
	Free         int     `json:"free"`
	Default      int     `json:"default_disk_gib"`
	Max          int     `json:"max_disk_gib"`
	Confidential *bool   `json:"confidential"`
}

// replacementOffer is the cheapest free machine of the same shape whose disk
// holds the old one's, and the disk to ask for: 0, the offer's own.
func replacementOffer(all []replaceOffer, vcpus, memory, disk int) (best replaceOffer, ask int, ok bool) {
	for _, o := range all {
		if o.VCPUs != vcpus || o.Memory != memory || o.GPUs > 0 || o.Confidential != nil && !*o.Confidential || o.Free < 1 || max(o.Default, o.Max) < disk {
			continue
		}
		if !ok || o.PerHour < best.PerHour {
			best, ok, ask = o, true, 0
			if o.Default < disk {
				ask = disk
			}
		}
	}
	return best, ask, ok
}

type counted struct {
	r io.Reader
	n atomic.Int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// replaceVia runs every step as a command of its own with the key directory
// it is about, whatever $SBXKEY_DIR says; pass is the new key's passphrase.
func replaceVia(r replacement, pass []byte) replaceOps {
	command := func(dir string, args ...string) *exec.Cmd {
		cmd := exec.Command(selfPath(), args...)
		cmd.Env = append(withoutPassphrase(), keyDirEnv+"="+dir, "TRAJRL_NO_UPDATE=1")
		return cmd
	}
	run := func(cmd *exec.Cmd, show bool) error {
		var errb lockedBuffer
		cmd.Stderr = &errb
		if show && interactive() {
			cmd.Stderr = io.MultiWriter(os.Stderr, &errb)
		}
		err := cmd.Run()
		if msg := strings.TrimSpace(errb.String()); err != nil && msg != "" {
			return errors.New(msg)
		}
		return err
	}
	in := func(name, script string) *exec.Cmd {
		dir := r.was
		if name == r.fresh() {
			dir = r.dir
		}
		return command(dir, "ssh", name, "--", shellJoin([]string{"sh", "-c", script}))
	}
	return replaceOps{
		trajrl: func(dir string, args ...string) error {
			cmd := command(dir, args...)
			if dir == r.dir && slices.Contains([]string{"new", "restart", "start", "verify"}, args[0]) {
				done, err := givePassphrase(cmd, pass)
				if err != nil {
					return err
				}
				defer done()
			}
			return run(cmd, false)
		},
		remote: func(name, script string) (string, error) {
			var out strings.Builder
			cmd := in(name, script)
			cmd.Stdout = &out
			err := run(cmd, false)
			return out.String(), err
		},
		carry: func(from, send, to, receive string) (string, error) {
			pr, pw := io.Pipe()
			through := &counted{r: pr}
			var out strings.Builder
			sent := make(chan error, 1)
			go func() {
				cmd := in(from, send)
				cmd.Stdout = pw
				err := run(cmd, false)
				pw.CloseWithError(err)
				sent <- err
			}()
			over := make(chan struct{})
			defer close(over)
			go func() {
				for {
					select {
					case <-over:
						return
					case <-time.After(15 * time.Second):
						fmt.Fprintf(os.Stderr, "    %.2f GB sent, compressed\n", float64(through.n.Load())/1e9)
					}
				}
			}()
			cmd := in(to, receive)
			cmd.Stdin, cmd.Stdout = through, &out
			err := run(cmd, false)
			pr.CloseWithError(errors.New("the receiving side ended"))
			if sendErr := <-sent; sendErr != nil {
				return "", fmt.Errorf("%s: %w", from, sendErr)
			}
			if err != nil {
				return "", fmt.Errorf("%s: %w", to, err)
			}
			return out.String(), nil
		},
		say: func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	}
}

func withoutPassphrase() (env []string) {
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if k != ownerkey.PassphraseFileEnv && k != ownerkey.PassphraseCmdEnv && k != keyDirEnv {
			env = append(env, e)
		}
	}
	return env
}

// newKeyPass is the new key's passphrase. One given for every key in the
// environment is most likely the old key's: if it does not open this one, it
// is looked for as if it were not there.
func newKeyPass(dir, passFile string) ([]byte, error) {
	path := ownerkey.KeyFileIn(dir)
	try := func() ([]byte, error) {
		pass, err := ownerkey.Passphrase(dir, passFile, "Passphrase of the new key, "+path+": ")
		if err != nil {
			return nil, err
		}
		if _, err := ownerkey.LoadKeyFile(path, pass); err != nil {
			return nil, err
		}
		return pass, nil
	}
	pass, err := try()
	if passFile == "" && err != nil && (os.Getenv(ownerkey.PassphraseFileEnv) != "" || os.Getenv(ownerkey.PassphraseCmdEnv) != "") {
		os.Unsetenv(ownerkey.PassphraseFileEnv)
		os.Unsetenv(ownerkey.PassphraseCmdEnv)
		pass, err = try()
	}
	return pass, err
}

func keyReplaceCmd(args []string) int {
	const usage = "usage: %s key replace NAME -to DIR [-passphrase-file FILE] [-y] [--json]"
	fs := flag.NewFlagSet(prog+" key replace", flag.ContinueOnError)
	to := fs.String("to", "", "the directory of the new key; made there if there is none")
	passFile := fs.String("passphrase-file", "", "a file only you can read holding the new key's passphrase")
	yes := fs.Bool("y", false, "do it without asking")
	asJSON := fs.Bool("json", false, "print the result as one JSON object")
	pos, _, err := parseAround(fs, args[1:])
	if err != nil {
		return flagError(err)
	}
	if len(pos) != 1 || *to == "" {
		return fail(clierr.Usage, usage, prog)
	}
	name := pos[0]
	r := replacement{name: name}
	for _, n := range []string{name, r.fresh(), r.old()} {
		if !ownerkey.ValidName(n) {
			return fail(clierr.Usage, "%q is not a sandbox name", n)
		}
	}
	if r.dir, err = filepath.Abs(*to); err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	if r.was = keyDirOf(name, ""); r.was == "" {
		r.was = keycmd.DefaultDir()
	}
	if r.was, err = filepath.Abs(r.was); err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	if r.was == r.dir {
		return fail(clierr.Usage, "%s's key is in %s already: name another directory for the new one", name, r.dir)
	}
	c, err := loadConfig()
	if err != nil {
		return fail(clierr.Transport, "%v", err)
	}
	out, err := entryOutput(c, "show", name, "--json")
	if err != nil {
		return failErr(clierr.Failed, err)
	}
	var v struct {
		State, Size  string
		VCPUs        int `json:"vcpus"`
		Memory       int `json:"memory_gib"`
		Disk         int `json:"disk_gib"`
		GPUs         int `json:"gpus"`
		Confidential *bool
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return fail(clierr.Failed, "show %s: %v", name, err)
	}
	switch {
	case v.GPUs > 0 || v.Confidential != nil && !*v.Confidential:
		return fail(clierr.Usage, "%s's disk is not locked with your key: there is nothing to replace", name)
	case v.State != "running":
		return failNext(clierr.Failed, prog+" start "+name, "%s is %s: it must run to be copied. next: %s start %s", name, v.State, prog, name)
	}
	if all, ok := listed(c); ok {
		for _, n := range []string{r.fresh(), r.old()} {
			if _, there := all[n]; there {
				return fail(clierr.Failed, "you have a sandbox %s already, a name this needs: rename it or remove it first", n)
			}
		}
	}
	again := prog + " " + shellJoin(append([]string{"key"}, args...)) + " -y"
	base, size, err := r.look(replaceVia(r, nil), name)
	if err != nil {
		return failErr(clierr.Failed, fmt.Errorf("%s cannot be moved, and nothing was changed: %w", name, err))
	}
	var offers []replaceOffer
	if out, err = entryOutput(c, "offers", "--json"); err == nil {
		err = json.Unmarshal(out, &offers)
	}
	if err != nil {
		return failErr(clierr.Failed, err)
	}
	offer, disk, ok := replacementOffer(offers, v.VCPUs, v.Memory, v.Disk)
	if !ok {
		return fail(clierr.Failed, "no machine is free now for a sandbox of %d vCPU and %d GiB with a disk of at least %d GiB; nothing was changed. Try again later", v.VCPUs, v.Memory, v.Disk)
	}
	r.offer, r.disk = offer.ID, disk
	what := fmt.Sprintf("A new sandbox (%s, %s an hour, on %s) takes over all of %s under the key in %s. %s's services stop while its %.2f GB are copied, down to this machine and up again, and what does not start by itself at a boot stays stopped; both sandboxes are charged until you remove the old one", v.Size, money(offer.Currency, offer.PerHour), offer.ID, name, r.dir, name, size/1e9)
	switch {
	case *yes:
	case !interactive() || *asJSON:
		return failNext(clierr.NeedsOwner, again, "%s; without a terminal to confirm on, it is done only with -y: %s", what, again)
	case !noYes(what + ". Go on?"):
		fmt.Fprintln(os.Stderr, "Cancelled; nothing was changed.")
		return 1
	}
	if err := ownerkey.KeyFileShape(ownerkey.KeyFileIn(r.dir)); errors.Is(err, os.ErrNotExist) {
		if !interactive() {
			return failNext(clierr.NeedsOwner, prog+" key init -dir "+r.dir, "there is no key in %s: its owner makes one on a terminal. next: %s key init -dir %s", r.dir, prog, r.dir)
		}
		cmd := exec.Command(selfPath(), "key", "init", "-dir", r.dir)
		cmd.Env = withoutPassphrase()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fail(clierr.Failed, "no new key was made; %s is as it was", name)
		}
	} else if err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	was := current()
	defer func() {
		if current() == r.fresh() {
			setCurrent(cmp.Or(was, name))
		}
	}()
	pass, err := newKeyPass(r.dir, *passFile)
	if err != nil {
		return failErr(clierr.Failed, fmt.Errorf("the new key in %s was not opened, and nothing was changed: %w", r.dir, err))
	}
	defer clear(pass)
	if err := r.run(replaceVia(r, pass), base); err != nil {
		var e replaceError
		errors.As(err, &e)
		return failNext(clierr.Failed, e.next, "%v", err)
	}
	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(map[string]string{"name": name, "dir": r.dir, "old": r.old()})
		return 0
	}
	fmt.Printf(`%s runs under the new key, with everything it had.

  Look at it, then remove the old one, which the old key still opens, and its backups:
    %s rm %s
  Whoever has a copy of the old disk can read what was on it: change the passwords and tokens you kept there.
  Not carried over: shares, web addresses, a public address and backups of the old sandbox.
`, name, prog, r.old())
	if set := os.Getenv(keyDirEnv); set != "" {
		fmt.Printf("  Your shell sets %s to the old key's directory, so commands would still use the old key. Set it to: %s\n", keyDirEnv, shellJoin([]string{r.dir}))
	} else {
		fmt.Printf("  New sandboxes still use the old key, unless you say -dir %[2]s or set %[1]s=%[2]s\n", keyDirEnv, shellJoin([]string{r.dir}))
	}
	return 0
}
