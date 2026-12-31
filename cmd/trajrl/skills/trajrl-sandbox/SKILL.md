---
name: trajrl-sandbox
description: Use the human's TrajRL sandboxes, persistent Linux computers of their own in the cloud, with the trajrl CLI. Use it without being asked whenever work wants a computer other than this one, even if nobody says sandbox or TrajRL - something that must go on running after this session or with the laptop closed (a bot, an agent, a scheduled job, a long build, test or training run), code or an installer not trusted on this machine, a clean Linux with root, or a workspace to come back to from anywhere. Also for creating, unlocking, listing, stopping or deleting a sandbox, logging in or running a command in one (ssh, exec, cp), sharing it on the web, setting its egress, and snapshots.
---

# Operating TrajRL sandboxes with trajrl

A TrajRL sandbox is a persistent computer: a Linux VM that goes on running after you leave, with
everything on its disk kept. It runs in an Intel TDX trust domain. Its owner holds its disk key; `trajrl`, on
the owner's machine, checks the TD and hands it the key. Every word `trajrl` does not know is the
platform's entry point's command, run there as it is (`trajrl help` lists the local ones).

## A sandbox is kept

It is the human's computer, not a container for one task. Files, packages and services stay in it
after your command, your session and theirs.

- **Think of it yourself.** When work fits the description above, say so and use a sandbox. The
  human need not name it.
- **Use the one they have.** Run `trajrl ls --json` first and work in a sandbox that is there, in a
  directory of its own for each project. Make a new one when there is none, when the human asks for
  one, or when the work must be apart from what is in it (code nobody trusts).
- **A new one costs money.** If the human did not ask for a sandbox, tell them its price an hour
  (`trajrl sizes --json`) and wait for their yes. If they did, make it and tell them the price.
  Name it for what it is for over months (`dev`, `bots`), not for the task (`test-run-3`).
- **Leave it running when the work is done.** Finishing is no reason to `stop` or `rm` it, nor is
  saving money: do either only when the human asks for it. Remove your own temporary files, not the
  sandbox.
- **Make what must go on a service.** A command of `exec` or `ssh` may end with your connection. Write a systemd
  unit with `Restart=always`, `systemctl enable --now` it, and check it with `systemctl is-active`. It then also
  comes back by itself after a restart, once the sandbox is unlocked.
- **End by telling the human** the sandbox's name, what is in it or runs in it, how to come back
  (`trajrl ssh NAME`), and that it goes on running, at its price an hour, until they stop it.

## Rules

These hold for every command below, with no exception:

- **Secrets stay unseen.** The owner's key file (`owner.key` in sbxkey's directory), recovery
  phrase, passphrase files, SSH private keys and `-registry-auth` files are read only by `trajrl`
  itself. Pass their paths; leave their contents unopened and unprinted.
- **Ask the human first, every time**, and wait for a clear yes about this sandbox, before running
  anything with one of: `rm NAME --yes`, `-accept-older N`, `-accept-newer N`,
  `-accept-shape SHAPE`, `-accept-recovered`, `-first-boot`, `rollback-accept NAME --yes`,
  or `new` of a GPU machine (`--gpu`, `--offer MACHINE:MODELxN`,
  `--size MODELxN`) with `-y`. Each one destroys data, accepts a disk or a machine the tool would
  otherwise refuse, or rents a whole GPU
  machine by the hour. Show the human the exact command and the message that suggested it; for a
  GPU machine, its price from `trajrl offers` too.
- **No interactive screen.** Never run `trajrl dashboard` or `trajrl tui` (the screen is for
  people); read `trajrl status --json`, whose `next` is the command to run next, and run commands.
- **Run `next` until it is empty.** `trajrl status --json` has a top-level `next` (this machine's
  `setup` first, then its sandboxes), and a failing command's `--json` error may carry one too.
  Run it, then read `trajrl status --json` again, until `next` is `""` (but for `trajrl onboard -y`: "Set up once",
  step 4). Hand it to the human when
  it needs them: a sign-in in a browser, a passphrase, or a file only they have (`FILE`, `NAME`).
- **JSON for reading.** Add `--json` to every entry point command (`ls`, `show`, `stop`, ...) and
  parse that; the plain text is for people and changes.
- **Always give NAME.** Without it, `ssh`, `exec` and `cp` use the sandbox current in the shell,
  and each command you run starts in a new shell that has none. `trajrl ls --json` lists the names.
- Commands that ask for a passphrase (`new`, `start`, `restart`, `unlock`, `verify -owner`) need the human at
  the terminal, or a `-passphrase-file FILE` or `-passphrase-cmd COMMAND` the human named, unless
  `trajrl key passphrase --json` says `from` is `keychain`, `bws` or `command`: then they ask nothing. With `bw` or
  `op` the human may have to open the vault first. With `fido2` the human must touch their security key within
  about 30 seconds, once for each such command: say so before you run it, and run it again if nobody did. Choosing
  the place is the human's: `trajrl key passphrase`.
- **A leaked key** (the human says so): `trajrl key replace NAME -to DIR` moves a sandbox to a new key. It stops the
  sandbox's services, charges for two sandboxes until the old one is removed, and needs the human to make the key
  in DIR first. Without `-y` it only says what it would do: show that to the human, and add `-y` when they agree.
  Never remove NAME-old yourself.

## Set up once

`trajrl onboard --json` lists what this machine still lacks, each step with its `next`; it exits 1 until `ready` is
true. Two steps are the human's: approving the sign-in, and making the disk key.

1. **Sign in.** Run `trajrl auth login --no-wait --json`. Give the human `verification_uri_complete` and `user_code`:
   they open the link on any device, sign in (a new account is made there), check that the page shows the same code,
   and authorize. Then run `trajrl auth login --wait --json`. It returns when they have; if your command's time runs
   out first, run it again. The code lasts 10 minutes: after that, start again. The sign-in lasts 30 days, acts with
   the human's own rights, and ends with `trajrl auth logout`.
2. **SSH key.** With none on this machine, `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519`; never over a file that
   exists. For another key of the human's, give `trajrl new` its path with `-i KEYFILE`.
3. **Disk key.** Ask the human to run `trajrl key init` in a terminal of their own: it asks for a passphrase and shows
   the recovery phrase once. Neither is for you to see. If they have a key already, it is `trajrl key restore`.
4. **Launch policies.** `trajrl new NAME -y` accepts the published ones, which come with the program.
   Until then `next` may say `trajrl onboard -y`, which also adds lines to the human's `~/.ssh/config`: skip that
   `next`, unless they want `ssh root@NAME.DOMAIN`.
5. **Credit.** `trajrl billing --json` is the balance. For more, `trajrl billing topup AMOUNT --json` answers a payment
   page's `url`: give it to the human, who pays there. When the balance runs out, every sandbox is removed with its
   disk at once: tell the human before it comes to that. `burn_per_hour` and `hours_left` there say when.

## Sandboxes

| Task | Command |
|---|---|
| list, or only those whose name fits | `trajrl ls --json`, `trajrl ls 'exp-*' --json` |
| one sandbox: state, size, `https_url`, `ssh_command` | `trajrl show NAME --json` |
| sizes and their prices, machines on offer (each `id`, vCPUs, memory, GPUs, `per_hour`, `free`), images there are | `trajrl sizes --json`, `trajrl offers --json`, `trajrl images --json` |
| create (verifies the TD, unlocks the first boot); the platform picks the machine | `trajrl new NAME [--size 1c2g\|2c4g\|4c8g] [--image I]` (default 1c2g) |
| start a stopped one, or unlock one in state `waiting for its owner's key` | `trajrl start NAME`, `trajrl unlock NAME` |
| wait until running | `trajrl wait NAME --json` |
| stop (only when the human asks) | `trajrl stop NAME --json` |
| restart: stop, then start and unlock | `trajrl restart NAME --json` |
| rename | `trajrl rename OLD NEW` |
| delete for good (ask first) | `trajrl rm NAME --yes --json` |
| why it does not come up | `trajrl show NAME --log --json` |

A start or unlock that ends in `REFUSED` stops the sandbox and prints the one command that would
accept it. Report the message to the human; it is theirs to decide (rules above). The
`trajrl-verify` skill explains the verdicts.

## GPU sandboxes

A GPU sandbox is a whole GPU machine rented by the hour, and it is **not confidential**: no TD,
no disk key, no launch policy. Tell the human, with its price, before asking for the yes (rules
above): "Not confidential: the machine's provider can see your data. Your data lives only on this
machine." A stopped one pays its running price; it is removed with its data at once when the balance runs out;
renting one needs a balance of 24 hours of its price.

- `trajrl new NAME --offer MACHINE:MODELxN -y --json` returns when it runs, with the account's SSH
  keys in it; it takes no `-setup-script`, `-prompt`, `-env` or `--image`.
- `trajrl show NAME --json` has `"confidential": false`. `trajrl unlock` and `trajrl verify` of it
  say there is nothing to unlock or verify; `trajrl start` and `restart` only start it.
- `trajrl ssh`, `exec` and `cp` take its SSH host key at the first login (nothing verifies it).

## Copies of your data

The platform makes no backups of any sandbox: its data is only on its machine, and is gone if that
machine is. Copy what matters out yourself (`trajrl cp NAME:/PATH LOCAL`), and into a new sandbox
(`trajrl cp LOCAL NAME:/PATH`) if a machine is lost.

## Inside a sandbox

- `trajrl ssh NAME -- COMMAND` logs in with the host key verified on this machine.
- `trajrl exec [-cwd DIR] [-env K[=V]]... [-stdin] [-timeout SECONDS] NAME -- COMMAND [ARG...]` runs
  one command, without a shell, over the same ssh path; its exit status is the command's (137 when
  killed at the time limit, default 60, at most 300). Stdin is empty unless `-stdin`. Flags go
  before NAME.
- `trajrl cp LOCAL NAME:/PATH` and `trajrl cp NAME:/PATH LOCAL` copy one file over ssh too.

All three accept only a host key verified here. When one is refused, its message names the one
command to run first (`trajrl verify NAME`, `trajrl unlock NAME`, `trajrl start NAME`); run it,
then try again.

## Web, network, copies

| Task | Command |
|---|---|
| let anybody on the Internet reach TCP port PORT of it, or close it; what listens there decides who gets in, and what is not encrypted the machine's provider can read | `trajrl share port NAME PORT --json` (`shared_ports[].address` is where: `IP:PORT`), `trajrl share port-rm NAME PORT --json` |
| serve its web ports 443/80 publicly, or stop | `trajrl share set-public NAME --json`, `trajrl share set-private NAME --json` |
| a domain of the owner's | `trajrl domain add NAME DOMAIN --json`, `trajrl domain ls NAME --json` |
| what it may connect to | `trajrl egress NAME --json`; set with `trajrl egress NAME open\|none\|allow DEST... --json` |
| snapshots (stop NAME first) | `trajrl snapshot new NAME --json`, `trajrl snapshot ls NAME --json` |
| delete a snapshot (ask first: it is gone for good) | `trajrl snapshot rm NAME ID --json` |
| restore a snapshot (ask first: it replaces the disk) | `trajrl snapshot restore NAME ID --yes --json` |

After a snapshot restore, the next `trajrl start NAME` is refused as an older disk and prints
`trajrl start NAME -accept-older N`: that is expected, and still the human's to confirm.
