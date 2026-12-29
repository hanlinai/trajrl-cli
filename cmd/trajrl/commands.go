package main

// Command is one of trajrl's own commands. Every other first word, and
// everything after "entry", goes to the platform's entry point as it is.
type Command struct {
	// Name is the command's first word.
	Name string
	// Usage is what follows it.
	Usage string
	// Help says what it does.
	Help string
}

// Commands is trajrl's command table (#123). The tests, and the website's
// tests (tests/sbx.test.mjs), read it: keep one entry a line.
var Commands = []Command{
	{Name: "setup", Usage: "-entry HOST:PORT -entry-key 'ssh-ed25519 AAAA...' [-i KEYFILE] [-ssh-dir DIR] | setup --remove [-ssh-dir DIR]", Help: "set this machine up: the entry point, its key pinned, for trajrl and for your ssh"},
	{Name: "auth", Usage: "[login] [-site URL] [--json] [--no-wait | --wait] [--token-stdin] [-no-browser] | auth whoami [--json] | auth logout", Help: "sign in at the website: opens it in your browser (elsewhere, a page and a one-time code to enter on any device); changes nothing in your ~/.ssh. --no-wait starts it for an agent, --wait finishes it; --token-stdin or TRAJRL_TOKEN for CI"},
	{Name: "onboard", Usage: "[-y] [--json]", Help: "set this machine up, step by step: sign in, SSH key, the platform, a disk key, a launch policy; done steps show ✓, it asks only for what is missing, and run again it goes on where it stopped; without a terminal, with -y or --json it asks nothing and names the next command (exit 1 until ready)"},
	{Name: "key", Usage: "init|restore|backup-check [-dir DIR] [-passphrase-file FILE] [-from FILE] | passphrase [bw|bws|op|keychain|fido2 [-spare] [-with-pin]|command|typed [WHICH]] | replace NAME -to DIR [-y] [--json]", Help: "your key file: make it, rebuild it from the recovery phrase, check your written phrase; passphrase: choose once where its passphrase comes from, instead of typing it; replace: move a sandbox to a new key, if the old one leaked"},
	{Name: "keys", Usage: "list|add|remove|sync NAME ... | sync --all | status [--json]", Help: "your signed statement of SSH keys, which your sandboxes follow; sync --all feeds it to every running sandbox, status shows which applied it"},
	{Name: "recovery-key", Usage: "init [-sign-with FILE] [-replace]", Help: "a recovery key, shown once, kept offline"},
	{Name: "new", Usage: "[flags] [NAME] [--size 1c2g|2c4g|4c8g] [--disk GIB] [flags of the entry point's new ...] [--gpu] [-y] [--json]", Help: "create NAME on a machine on offer, then verify its TD and unlock its first boot; it becomes this shell's current sandbox. Without NAME: a made-up name and the system image. On a terminal, without --size, it lists the sizes for you to pick one, with GPU machines last where you are offered any, shows the price and what your balance pays, and asks what is missing (the image when NAME is given, a disk key), Enter taking the default. --size asks for a size, 1c2g, 2c4g or 4c8g (vCPUs and GiB of memory; without a terminal, or with -y, the default is 1c2g), and the platform puts it on any machine with a free slot of that size, or, when every one is taken, on a bigger slot at the price of the size asked for. Its launch policy is computed from the vCPUs and memory of the slot it is given. -setup-script FILE, before NAME, runs FILE once, as root, in it after its first boot (- reads it from standard input). --offer ID takes the machine you choose from trajrl offers. --gpu lists the GPU machines; a GPU machine is rented only after its price is shown and you say yes (-y without a terminal). If the first unlock fails, new NAME again with the same options carries on with that sandbox: this machine keeps its request id until an unlock succeeds or trajrl rm NAME"},
	{Name: "start", Usage: "NAME [flags] [--json]", Help: "verify NAME's TD and unlock its boot (the platform starts it if stopped); a GPU sandbox, not confidential, is only started"},
	{Name: "restart", Usage: "NAME [flags] [--json]", Help: "stop NAME, then start it as start does: verify its TD and unlock its boot (a restart the platform makes by itself waits for your key: trajrl unlock NAME)"},
	{Name: "unlock", Usage: "NAME [flags] [--json]", Help: "verify NAME's TD and unlock the boot that waits for your key; a GPU sandbox is not confidential and has nothing to unlock"},
	{Name: "keep", Usage: "NAME... [-dir DIR] [-i KEYFILE]", Help: "run it on a machine of yours that is always on: while it runs, it starts and unlocks NAME again whenever the platform stopped it (its host restarted), as start does, at most 24 times in 24 hours. Not one that you stopped, that its guest shut down, or whose account ran out; and it accepts nothing in your place: what start refuses, such as a disk recovered on another machine, waits for you. Needs a passphrase that nobody types: trajrl key passphrase"},
	{Name: "restore", Usage: "NAME --offer ID [-y] [flags of start] [--json]", Help: "put NAME's newest backup on another machine (an offer of trajrl offers), when NAME is stopped or its machine is known to be down (the operator fenced it), then verify its TD and unlock it there as start does; your record of NAME takes the offer's shape"},
	{Name: "known-hosts", Usage: "[NAME] | --share NAME | --import 'LINE'", Help: "write the SSH host keys on your record where your ssh reads them; --share prints NAME's for a colleague, --import records the one an owner gave you"},
	{Name: "rename", Usage: "[-domain D] [-ssh-known-hosts PATH] OLD NEW", Help: "rename a sandbox at the platform (if it is not yet) and on your record"},
	{Name: "verify", Usage: "NAME [-owner] [--json] | verify --all [-owner -passphrase-file FILE]", Help: "check a running sandbox from here: Intel's signature, the image you expect, your SSH session ends in it; a GPU sandbox is not confidential and has nothing to verify"},
	{Name: "ssh", Usage: "[NAME] [-- ARGS...]", Help: "log in to NAME (none: this shell's current sandbox) with your ssh, accepting only the host key verified on this machine"},
	{Name: "proxy", Usage: "HOST PORT", Help: "ssh's ProxyCommand (setup installs it): carries one SSH connection to HOST (NAME.DOMAIN) through the entry point; prints nothing else"},
	{Name: "exec", Usage: "[-cwd DIR] [-env K=V]... [-timeout S] [-stdin] [--json] [NAME] -- COMMAND [ARG...]", Help: "run a command in NAME (none: this shell's current sandbox) over ssh, as trajrl ssh does: only its verified host key accepted; exit status the command's. It is killed after -timeout S seconds, default 60, at most 300; a longer one: trajrl ssh NAME -- COMMAND"},
	{Name: "cp", Usage: "[-mode OCTAL] [--json] LOCAL [NAME]:/PATH | [NAME]:/PATH LOCAL", Help: "copy a file into or out of NAME (:/PATH: this shell's current sandbox) over ssh, as trajrl ssh does: only its verified host key accepted. Copied in, the file gets -mode in the sandbox (default: the local file's mode); copied out, an existing local file keeps its mode and a new one gets the sandbox file's mode under your umask (on Windows always writable)"},
	{Name: "policy", Usage: "list | add FILE | rm NAME", Help: "the launch policies (measurements) you accept, used when no -policy is given; the published policies this trajrl carries (new image revisions too) are added by themselves, but one you removed with policy rm"},
	{Name: "share", Usage: "ssh NAME ACCOUNT | ...", Help: "the entry point's share, as it is; after share ssh, the command that gives ACCOUNT NAME's verified host key"},
	{Name: "backup", Usage: "export NAME|ID [BACKUP] [-dir DIR] [--json] | the entry point's backup ...", Help: "export: download a backup of NAME (encrypted, as stored, every chunk checked) for a restore without the platform; a removed sandbox's by its ID, for 30 days"},
	{Name: "doctor", Usage: "[--json]", Help: "check this machine's setup: configuration, entry point, SSH key, your ssh's lines, owner key, recovery key, policies; exit 1 on a failure"},
	{Name: "status", Usage: "[--json]", Help: "your sandboxes with what this machine knows of them, and the command to run next (agents: --json)"},
	{Name: "dashboard", Usage: "", Help: "the full-screen view of your sandboxes, in a terminal, once this machine is set up; every key runs one of these commands"},
	{Name: "tui", Usage: "", Help: "the same as dashboard"},
	{Name: "skills", Usage: "list | show NAME | install [-dir DIR] [-force] [NAME...]", Help: "the skills trajrl carries for coding agents; install puts them in ~/.claude/skills"},
	{Name: "version", Usage: "[--json]", Help: "trajrl's version"},
	{Name: "update", Usage: "[--json]", Help: "update trajrl to the latest release now, its SHA-256 checked against the release's SHA256SUMS; otherwise trajrl does it by itself at most once an hour before a command (TRAJRL_NO_AUTO_UPDATE=1: never; not for a trajrl a package manager installed)"},
	{Name: "help", Usage: "[COMMAND]", Help: "this list; with COMMAND, that command in full, the platform's from its own reference"},
	{Name: "entry", Usage: "ARGS...", Help: "the platform's command ARGS as it is, also one named like one of trajrl's; trajrl entry help is the platform's full reference"},
	{Name: "sbxkey", Usage: "ARGS...", Help: "the old sbxkey, as it is"},
	{Name: "sbxverify", Usage: "ARGS...", Help: "the old sbxverify, as it is"},
	{Name: "sbxapi", Usage: "ARGS...", Help: "the old sbxapi, as it is"},
}
