# net-sftp-forwarder

> Copyright (c) 2026 Mattia Cabrini
> 
> SPDX-License-Identifier: MIT

A small, generic file mover for GNU/Linux and BSD. It watches one or more source
directories and forwards eligible files to remote hosts over SSH, once a minute,
driven entirely by configuration. Each configuration file is one transfer job.
A file is forwarded only when its owner user and group match the patterns you
set; on success the local file is removed, so this is a move, not a copy.

Delivery uses SFTP, so it works against stock `sshd` with nothing installed on
the far side — including restricted accounts with a `nologin` shell and a forced
`internal-sftp` command.

## Install

```
git clone <repo> net-sftp-forwarder
cd net-sftp-forwarder
make check          # optional: checks the scripts and the Go code
sudo make install   # builds the forwarder, installs it and the cron entry
```

`make install`:

- builds the forwarder and installs the binary into
  `/usr/local/libexec/net-sftp-forwarder`;
- creates the configuration directory `/usr/local/etc/net-sftp-forwarder/conf.d` and drops a
  documented `service.conf.sample` there;
- creates an empty `/usr/local/etc/net-sftp-forwarder/known_hosts`; and
- adds one marked line to `/etc/crontab` that runs the forwarder every minute.

It is safe to re-run: it updates everything in place.

```
sudo make regen-key   # replaces a job's SSH key; asks which one (see "Keys")
sudo make uninstall   # removes the binary and the cron entry; keeps your configs
```

## Requirements

- To build: the Go toolchain (1.25 or later). Nothing Go-related is needed at
  runtime — the installed binary is self-contained.
- A POSIX `/bin/sh` for the install scripts (works with `dash` on Linux and
  the base `sh` on BSD).
- The OpenSSH client tools only where noted: `ssh-keygen` for `make config`'s
  optional key-generation step and for `make regen-key`, `sftp` for `make
  config`'s optional connection test, and `ssh-keyscan` for seeding host keys
  (see "Host keys" below) — the forwarder itself never runs any of them.
- `awk` for `make regen-key`, which reads and rewrites a job's configuration
  (any POSIX awk; nothing GNU-specific).
- Nothing on the remote host beyond a running `sshd` with the SFTP subsystem
  (the default).

## Configure

A job is a `*.conf` file in `/usr/local/etc/net-sftp-forwarder/conf.d`. Add a job by copying the
sample and editing it; remove a job by deleting its file. Every `*.conf` there is
run, independently, once a minute.

The quickest way to create one is `make config`, which walks you through the
fields and then, if you want, generates the SSH key and prints the public key to
add on the destination, and tests the connection — both steps optional:

```
sudo make config
```

Or copy the sample and edit it by hand:

```
sudo cp /usr/local/etc/net-sftp-forwarder/conf.d/service.conf.sample \
        /usr/local/etc/net-sftp-forwarder/conf.d/myjob.conf
sudo $EDITOR /usr/local/etc/net-sftp-forwarder/conf.d/myjob.conf
```

A configuration has five fields, plus two that describe the key (a `#` starts
a comment to end of line):

```
source:      /var/spool/example/out                     # dir whose files are sent
dst:         user@remote.example.org:/var/spool/in      # [user@]host:/remote/dir
file-user:   ^(app|deploy)$                             # owner user must match (regexp)
file-group:  ^staff$                                    # owner group must match (regexp)
key:         /usr/local/etc/net-sftp-forwarder/keys/example_ecdsa       # SSH private key, mode 0600
key-type:    ec                                         # ed25519 | ec | rsa
key-bits:    384                                        # ec: 384 or 521; rsa: >= 4096
```

(`key-bits:` is left out for `ed25519`, which has only one size.)

- **source** — the directory to scan (top level only; regular files only).
- **dst** — the remote target, split on the first colon into an SSH destination
  (which may carry `user@`; without it the user defaults to `root`) and an
  absolute remote directory. Write IPv6 literals in brackets
  (`user@[2001:db8::1]:/dir`); for a non-standard port set the optional
  `port:` key. The SSH client configuration (`~/.ssh/config`) is not read, so
  `Host` aliases do not apply here.
- **file-user** / **file-group** — regular expressions (Go/RE2 syntax) matched
  against the file's owner user and group. The match is anchored and
  full-string, so `log` does not match `catalog`. Leave a field empty to
  impose no constraint. A uid or gid with no name on the system is matched
  by its decimal number instead, so `^1001$` still catches files owned by
  an unmapped (for example, deleted) user.
- **key** — the SSH private key for this job. Keep it mode `0600`; the
  forwarder refuses keys with wider permissions, and passphrase-protected
  keys are unsupported (it runs unattended).
- **key-type** / **key-bits** — what kind of key that is: `ed25519`, `ec`
  (ssh-keygen's `ecdsa`) or `rsa`, and its size in bits. See "Keys" below.

Optionally, a job may set `known-hosts:` to use a different `known_hosts` file
than the global one, and `port:` for a non-standard SSH port (default 22).

### Keys

A job states the kind of key it uses, and the tool holds one floor for it:

| `key-type` | `key-bits`               | notes                                 |
| ---------- | ------------------------ | ------------------------------------- |
| `ed25519`  | omitted (always 256)     | the default; fastest, fixed size      |
| `ec`       | `384` or `521`           | **never below 384**; ssh-keygen ecdsa |
| `rsa`      | `4096` … `16384`         | **never below 4096**                  |

A configuration that asks for less — `key-type: ec` with `key-bits: 256`, say —
is rejected outright and its job is skipped, with the reason in syslog. The
type is matched case-insensitively, so `EC` and `ec` are the same key. Stating
only `key-type:` fills `key-bits:` in with the floor for that type (384 for
`ec`, 4096 for `rsa`).

Both lines are documentation that gets checked, not a generation setting.
Whenever the forwarder opens a connection it sizes the key it actually loaded —
an RSA key by its modulus, an EC key by its curve — and warns when that key is
weaker than the floor, or when the configuration says nothing about it, or when
the two disagree. The warning goes to syslog and, because it is a standing
complaint rather than a per-file outcome, it is also recapped at the bottom of
the mail cron sends for that run. It never stops a transfer: a job that is
moving files keeps moving them while its configuration is corrected. A job
that is idle says nothing, as always.

To replace a key with a fresh one of the type and size you want:

```
sudo make regen-key
```

It lists the jobs and asks which one to do:

```
Jobs in /usr/local/etc/net-sftp-forwarder/conf.d:
  1. invoices
  2. telemetry

Which job? (1-2, or 0 for all):
```

Answering `0` rotates every job, each with its own prompts and its own
confirmation, and carries on past any you skip. `JOB=myjob` names one outright
and skips the menu, for an unattended rotation.

For each job it reads the configuration, offers that job's current key type and
size as the defaults, warns what is about to happen, and only then writes the
new pair — then rewrites `key-type:`/`key-bits:` in the job's `*.conf` to match
and prints the new public key, with a hardened `authorized_keys` line, for you
to install on the destination account. After rotating several jobs it repeats
all of those lines in one block at the end, each under a `# <job> -> <dst>`
header that is itself a valid `authorized_keys` comment. The printout goes to
standard output while the prompts go to the terminal, so
`sudo make regen-key > newkeys.txt` collects the keys and still lets you answer
the questions. **The old private key is replaced, not archived**: between the
replacement and the moment you install the new public key on the destination,
that job fails to authenticate and its files wait in the source directory.
`FORCE=yes` answers the confirmation in advance, for an unattended rotation.

### Host keys

The forwarder verifies the remote host key (`StrictHostKeyChecking=yes`) against
`/usr/local/etc/net-sftp-forwarder/known_hosts`. Seed it once per remote so connections do not
fail closed:

```
sudo sh -c 'ssh-keyscan remote.example.org >> /usr/local/etc/net-sftp-forwarder/known_hosts'
```

Pinning a single key type is enough: the forwarder tells the SSH client to
offer only the host-key algorithms you have actually pinned, so the
negotiation can never settle on a type the file cannot verify. (Seeding every
type with a plain `ssh-keyscan` — no `-t` — is still fine, and lets the server
pick its own preferred algorithm.)

For first-run convenience you may relax this by running with
`NET_SFTP_FORWARDER_STRICT=accept-new`, but pinning host keys ahead of time is the safer habit.

## How it works

Cron runs `net-sftp-forwarder-run` every minute. It takes a lock so runs never overlap, then
walks each `*.conf` in the config directory. For every regular file in a job's
`source`, it reads the file's owner user and group and checks them against the
job's patterns. A job with eligible files opens one SSH connection and reuses
it for all of them; a job with none stays off the network entirely. An
eligible file is uploaded to a temporary name on the remote — a leading-dot
`.part` file, invisible to a consumer's globs — and then renamed to its final
name in a single SFTP operation, so the file appears atomically and a consumer
never sees it half-written. A successful transfer removes the local file. A
failure leaves the file in place to be retried next minute and stops the rest
of that job, on the assumption the remote is unreachable; other jobs still
run.

Outcomes are written to syslog under the tag `net-sftp-forwarder` (on BSD, `/var/log/messages`):
a `forwarded:` line naming the file, destination, and matched owner, a
`failed:` line carrying the underlying error, or a `config error:` line for a
job that had to be skipped; ignored oddities such as an unknown key get a
`config warning:` line, and a key that disagrees with its `key-type:` /
`key-bits:` gets a `key warning:` line (see "Keys"), which is also recapped on
standard error so cron mails it. Idle minutes are silent.

Producers that write into a `source` directory should deposit atomically (write
elsewhere, then rename into place), so the forwarder never picks up a
half-written file.

## Environment

The forwarder has no command-line flags; the environment is its whole
interface, and every variable has a sane default:

```
NET_SFTP_FORWARDER_CONFDIR      job directory      (default /usr/local/etc/net-sftp-forwarder/conf.d)
NET_SFTP_FORWARDER_KNOWN_HOSTS  global known_hosts (default /usr/local/etc/net-sftp-forwarder/known_hosts)
NET_SFTP_FORWARDER_LOCK         run-lock file      (default /var/run/net-sftp-forwarder.lock)
NET_SFTP_FORWARDER_TAG          syslog tag         (default net-sftp-forwarder)
NET_SFTP_FORWARDER_STRICT       host-key policy    (yes, the default, or accept-new)
```

## Limitations

Not recursive. Every eligible file is sent whole — no delta transfer, no
resume. A forwarded file is not archived locally; a successful send removes
it. The SSH client configuration (`~/.ssh/config`) is never read, and
passphrase-protected keys are unsupported. Configuration values cannot
contain `#` (it starts a comment); filenames in `source` carry no such
restriction — spaces and quotes are fine.

## License

MIT. See `LICENSE`.