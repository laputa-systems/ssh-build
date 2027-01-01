# Security status

**The OxiSH server is experimental.** Its Git mode has had one independent code review and one
author review; login mode (below) has had one independent review (the login-mode review record
lists its findings and their resolutions) and no second pass over the fixes. Do not expose it to the internet on the strength
of this document. The OpenSSH client is upstream OpenSSH 10.6p1 built without libcrypto; its security
posture is OpenSSH's.

## Scope of the server

Git mode (the default). Public-key authentication for one configured account, then `git-upload-pack` and
`git-receive-pack` on repositories under one configured root, executed from one configured
trusted Git directory. Everything else (shell, PTY, subsystems, forwarding, agent, X11, password
login, forced commands, `git-upload-archive`) is refused, and the code for it is deleted rather
than switched off.

## Trust boundary of Git mode

- The operator trusts: the Git binaries in `--git-dir`, the repositories under `--repo-root`
  (their config and hooks run as the server user), `authorized_keys`, and the host keys.
- Those paths must be owned by the server user and not writable by others; the server checks the
  ones it can (root, Git directory and binaries, repository directories, `authorized_keys` and its
  directory, host key files) and refuses to start or refuses the repository otherwise.
- A client is trusted with nothing: it can pick a service word and a repository name made of plain
  words, and set `GIT_PROTOCOL=version=2`. It never picks a program, path, option, or environment.
- Repository names are resolved component by component without following symlinks, then compared
  with the canonical path. A local attacker who can replace directories under the root between
  that check and Git opening the repository is outside the model.
- The server refuses to run as root. The session process runs as the same user as the server and
  **holds the host private key**: the server serializes it into the handoff so the session can
  sign key re-exchanges. The two-process split gives the server a place to authenticate and cap
  connections before any Git command runs; it is not a host-key isolation boundary. A Git
  command's own process never sees the key, but anyone who can run code as the server user can
  read the host key file.

## Login mode

`oxish-server --mode login` is a second, separate mode. It authenticates Ed25519 keys from a
server-owned accounts file (never `~/.ssh`) and by default gives the account its
own login shell: `pty-req`, `shell`, `exec` (`shell -c COMMAND`, with or without a terminal),
`window-change`, a fixed environment and exit status or signal, and the `sftp` subsystem (below).
Forwarding, agent, X11, every other subsystem and any other request are refused. Git mode keeps
every restriction above, including refusing all subsystems.

- **Privilege model.** The listener may run as root, only to accept, key-exchange and authenticate.
  It then starts `oxish-session` with an empty environment and the account's user, group and
  supplementary group IDs (resolved from the flat `passwd` and `group` files) as arguments. The
  session process becomes the account before the runtime has a second thread: `setgroups`, then
  group, then user (all of real, effective and saved), then it checks the IDs and the group list and
  that root cannot be regained (`setuid(0)` fails, and so does `setgid` to a group the account does
  not hold), sets `umask` 022 and marks itself non-dumpable (before the change as well as after it,
  and verified, because the kernel resets the flag to `fs.suid_dumpable` when the effective IDs
  change). The session process first calls `setsid`, so the account's non-terminal commands never
  inherit the listener's session or controlling terminal. Only then does it open the terminal and
  execute the shell. A failure at any step ends the session before anything runs. The host key
  arrives only after the drop and its receive buffer is wiped. A server that is not root can serve only the account it runs as. Accounts
  with user ID 0 or in group 0 are refused at startup and again in the session unless
  `--allow-root-login` is given; `nologin` and `false` shells are refused.
- **What the account can reach.** The session process holds the host private key (it signs
  re-exchanges) and runs as the account, next to the account's shell. The only barrier between them
  is that the process is non-dumpable (a test fails if `/proc/$PPID/{mem,environ,maps,fd}` can be
  opened from the shell, or if `ptrace` attach or `process_vm_readv` is allowed); any other local
  flaw that exposes a same-user process's memory exposes the host key. A user can signal their own
  session process. Killing it ends that connection only. Stopping it (`SIGSTOP`) leaves the
  connection hung and its slot held until the client disconnects or the account kills it; the
  per-account cap (below) and the per-address cap bound how many slots one account can pin, and a
  stopped process can no longer stall the listener (see the handoff bullet).
- **Handoff.** The listener passes the connection and state to the session process over a Unix
  socket with asynchronous I/O and waits at most 5 seconds for its acknowledgement. In login mode the
  session process already runs as the account when it acknowledges, so the account could otherwise
  stop it and pin a listener thread. On timeout the listener kills (`SIGKILL`) and reaps the process
  and drops the connection; no listener thread blocks on a process the account can signal.
- **Per-account cap.** At most 8 concurrent sessions per account (`max-sessions-per-account` in the
  `--config` file), enforced after authentication, in addition to the global (32) and per-address (8)
  caps, so one account cannot take every slot.
- **The session binary** and its directory must be owned by the server user or root and not be
  writable by group or others, and the binary must be a regular file, not a symlink; the listener
  checks at startup and again before every login, because a root listener executes it. Only the
  immediate directory is checked. Terminal slaves are mode 0600 and owned by the account.
- **User database.** `passwd` and `group` are read as bytes: a non-UTF-8 field (a Latin-1 GECOS) on
  any line does not break logins. The first line that names the account decides, as in libc; a
  defect in it fails the login closed and a later duplicate is never used.
- **Pre-authentication code runs as root** in the listener when it is started as root: key
  exchange, packet parsing and authentication are not isolated from root. That is the main reason
  to treat login mode as experimental; an unprivileged pre-authentication process is future work.
- **Dedicated key.** A `force-exec` file admits one key and one exact command. Each
  channel rejects every request except a matching exec. The session executes the
  configured argv directly after the identity check, with no terminal, client
  environment or client input. The key holder can repeat the invocation. Choose
  a program safe to repeat and protect it and its inputs from account writes.
  This policy does not sandbox the program or confer permission to inspect PID 1.
- **Ordinary client-supplied commands.** An `exec` string reaches the account's own shell as `-c COMMAND`
  with the account's rights, exactly as in OpenSSH.
  The environment is `TERM` (with a terminal, plain terminfo characters only, at most 64),
  `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH` from `--login-path`, and with `--accept-locale`
  `LANG` and `LC_*` (at most 16, 64 plain characters each). Everything else a client sends is dropped.
- **SFTP.** The `sftp` subsystem (version 3, with OpenSSH's `posix-rename`, `statvfs`, `fstatvfs`,
  `hardlink`, `fsync`, `lsetstat`, `limits` and `expand-path` extensions) runs inside the session
  process after the drop, on the channel's data stream, so each file operation has the account's
  credentials and `umask` 022; there is no helper program and no shell. Paths are resolved by the
  kernel against the account's home directory (a descriptor, never `chdir`); there is no chroot and no
  path filtering, so the account reaches what its credentials reach, as with OpenSSH's default. Symbolic
  links are followed except for `lstat`, directory listings, `lsetstat`, `readlink` and `symlink`, and
  descriptors are opened `O_CLOEXEC` and `O_NOCTTY`, so a device cannot become a controlling terminal.
  Files are opened non-blocking and made blocking only when they are regular files, so a FIFO or device
  cannot hold the session; regular-file reads and writes still run on the session's one thread, so a
  stalled network file system stalls that connection's other channels (and no other connection).
  Bounds: packets of at most 256 KiB (a bad length closes the channel), 255 KiB of data per read or
  write (advertised by `limits@openssh.com`), 256 open handles, 1024 queued requests, 1 MiB of
  unprocessed input (the channel window), responses produced only while under 512 KiB are waiting, 100
  names per directory reply, 4096-byte paths, and an SFTP session takes one of the connection's 4
  live-command slots. A malformed or oversized packet, a request before the version exchange or a
  second one ends the channel with exit status 1; an unknown request or extension gets
  `SSH_FX_OP_UNSUPPORTED`. **The session process holds the host key and is non-dumpable, but it now
  also opens files for the client.** `/proc/self/mem`, `maps` and `fd` of that very process are
  readable by itself regardless of the dumpable flag, so every opened file is checked with `fstatfs` and
  any file on a `procfs` (any mount of it, by any path or link) is refused with `SSH_FX_PERMISSION_DENIED`
  (`files_on_procfs_are_never_opened`, `login_sftp_cannot_read_the_session_process_through_procfs`).
  This is a deny-list for one file system type; another route to the process's memory or descriptors
  through the file system would defeat the seal, and the unprivileged-listener and host-key-in-listener
  alternatives below would remove the issue. The protocol parser is covered by unit tests but not yet
  fuzzed.
- **Terminals.** The terminal is opened after the drop, so its slave belongs to the account. The
  shell starts through `oxish-session launch`, which makes it a session leader with the terminal as
  its controlling terminal and then executes it; this avoids `unsafe` pre-exec hooks. Disconnection
  hangs the terminal up and escalates through `SIGTERM` to `SIGKILL` on the process group.
- **Limits.** Same connection limits as Git mode; 8 channels and 4 live commands per connection.
  A connection with a running command is not cut off for silence (dead peers are found by TCP
  keepalive and the 60 s write deadline); one without is closed after 5 minutes.
- **Not done:** no `utmp`/`wtmp`/`lastlog`, no PAM, no NSS (only flat files), no resource limits, no
  per-key options (`command=`, `from=`), no revocation without a restart, no `signal` requests.
  Login mode runs on Linux only (the server refuses it elsewhere). It also runs on Laputa's
  Asterinas kernel; at `37b7b61cc` the refusals, the privilege drop and the terminal checks pass
  ([phase 3](docs/interactive.md#3-login-mode-server-sshb-4)).

## Login-mode review record

An independent review of login mode (at the commit before the OxiSH refresh) found the following;
all but the last three are fixed, each with a test that fails without the fix.

| Severity | Finding | Resolution | Test |
|----------|---------|------------|------|
| High | The listener waited, with a blocking `recvmsg` on a runtime thread and no timeout, for the session process's acknowledgement; in login mode that process already runs as the account, which could stop it and pin enough threads to stall accept and authentication | asynchronous handoff, 5 s bound, `SIGKILL` and reap on timeout | `login_a_session_process_that_stops_cannot_stall_the_listener` |
| Medium | One account could hold every global session slot | per-account cap (default 8) | `login_one_account_cannot_hold_every_session` |
| Medium | Non-terminal commands inherited the listener's session and controlling terminal | `setsid` in the session process before the drop | `login_commands_without_a_terminal_leave_the_listeners_session` |
| Medium | Dumpable flag only cleared after the credential change; handoff buffer kept host-key bytes | cleared before and after and verified; buffer wiped; sealed-session test now also checks `maps`, `fd`, `ptrace` and `process_vm_readv` | `login_session_process_is_sealed_from_the_account` (the `ptrace` part needs `python3`) |
| Low | The session binary was executed by a root listener without owner or mode checks | startup and per-login trust check | `login_session_binary_and_its_directory_must_be_trusted` |
| Low | Terminal slave mode left as the system made it | `fchmod` 0600 | `login_terminals_belong_to_the_account_and_are_private` |
| Low | With `--allow-root-login`, an account in group 0 failed the regain-root probe | the probe uses a group the account does not hold | `login_allows_an_account_in_group_zero_only_when_root_login_is_allowed` (root only) |
| Low | A non-UTF-8 byte in any `passwd` or `group` line failed every login; a malformed first entry fell through to a later one | byte parsing, first match decides | `login::tests::non_utf8_in_other_fields_and_lines_does_not_break_a_login`, `the_first_matching_passwd_entry_decides_and_a_defect_in_it_fails_closed` |
| Accepted | Pre-authentication code runs as root in the listener | see above; unprivileged pre-authentication process is future work | |
| Accepted | The host key lives in the session process, next to the account's shell | alternative: keep signing in the listener (session asks it to sign re-exchanges); not done | |
| Accepted | Resource limits and `oom_score_adj` are inherited by sessions | run the server from a systemd or xinit unit that sets `LimitNPROC`, `LimitNOFILE`, `TasksMax`, `OOMScoreAdjust` and, to make the dumpable flag robust, leave `fs.suid_dumpable` at 0 | |

The accept loop already backs off for one second on `EMFILE`, `ENFILE`, `ENOBUFS` and `ENOMEM`
(`only_resource_exhaustion_is_backed_off_from`).

## Review record

The table and passes below describe Git mode.

An independent expert review (read-only, with live experiments against a running server) and the
author's own pass covered: SSH transport parsing and packet limits, KEX and rekey transitions,
the chacha20-poly1305@openssh.com construction and nonce handling, host key and public-key
authentication, authorization option parsing, Git command dispatch and filesystem confinement,
environment handling, PTY and shell escape paths, process lifecycle and signals, the handoff to the
session process, concurrency limits and backpressure, and the build supply chain.

No exploitable (P1) defect was found. Findings and their resolution:

| # | Severity | Finding | Resolution | Regression test |
|---|----------|---------|------------|-----------------|
| 1 | P2 | 32 idle TCP connections held every pre-auth slot for up to 90 s, locking out logins repeatedly | per-address pre-auth cap (4), 15 s key-exchange and 30 s auth deadlines, per-address session cap (8) | `idle_connections_from_one_address_cannot_lock_out_logins`, `per_address_limit_releases_on_drop` |
| 2 | P3 | A signature that verifies against the timing-equalizing dummy key would have completed authentication with no key options | dummy verification can never succeed a login | covered by `authorized_keys_*` and the e2e unauthorized-key case; the dummy path is unreachable without its private half |
| 3 | P3 | Refs named `x/HEAD`, `x/objects/y`, `x/refs/z` inside a repository made a look-alike nested repository addressable by name | a directory inside a repository, or one not owned by the server user and writable by others, is not a repository | `directories_inside_a_repository_are_not_repositories`, `repositories_writable_by_others_are_refused` |
| 4 | P3 | A peer that stops reading could pin a session slot; busy sessions had no inactivity bound; keepalive was the OS default | 60 s write deadline, 1 h bound for silent busy sessions, keepalive 60/15/4 s | `sessions_beyond_the_limit_are_refused` (cap) |
| 5 | P3 | Clients that send their first key exchange packet in the same segment as the identification string were dropped | only the identification line must be text | `binary_data_may_follow_the_identification_line` |
| 6 | P3 | Duplicate authorized keys with different `git-access` were accepted | duplicates are a startup error | `authorized_keys_require_an_explicit_git_access` |
| 7 | P3 | `WINDOW_ADJUST` after channel close; non-strict-KEX clients accepted (Terrapin exposure with this cipher) | no adjust after close; strict key exchange required | e2e (OpenSSH 10.6 negotiates strict KEX) |

A second review pass (after the table above) found four more, all fixed:

| # | Finding | Resolution | Regression test |
|---|---------|------------|-----------------|
| 8 | The per-address pre-auth slot was held for the whole session, so four live sessions blocked a fifth login | released when authentication succeeds | `established_sessions_do_not_use_up_the_pre_auth_allowance` |
| 9 | Commands being stopped no longer counted toward the 4-command limit, and shutdown did not wait for them | a permit per live process, held until it is reaped; shutdown waits for all | `closed_channels_keep_their_slot_until_the_command_is_reaped` |
| 10 | A client's maximum packet size below 512 was rounded up, so the server could send bigger packets than the client allowed | sizes below 128 are refused, others honored exactly | `channels_are_never_given_a_bigger_packet_size_than_the_peer_allows` |
| 11 | The Linux hardening gate missed an executable stack (multi-line `readelf` output) and did not require RELRO | parses `readelf -lW`, requires `GNU_STACK` without X, `GNU_RELRO`, no W+X load segment, no TEXTREL | `test/qualify-elf.Dockerfile` builds good and bad ELF fixtures |

Packaging also no longer trusts the checkout it runs in: each build writes `build-record.json`
(commit, input hash, toolchain, executable hashes) and `package*.sh` refuse binaries whose record
does not match the current inputs, and promote output only when every target passes.

Other fixes made while building this, each with a test: the exec path ran a client-supplied
program path (closed by `git::tests::executable_is_never_client_supplied` and the e2e hostile
command list); stderr was discarded (extended data now forwarded, `channel_stderr_*`); stdin writes
could block the session (queue bounded by the SSH window); stopping a command with a signal on
disconnect left push quarantine directories, so it now ends the command's stdin first and signals
it only if it lingers (`channel_disconnect_ends_stdin_before_any_signal` and the e2e interrupted
push);
unreadable or malformed host key files were skipped with a warning (`host_keys::tests`).

## Cryptography

Graviola is the only provider in the release graph (`sh scripts/check-crypto-graph.sh`, which
also scans `Cargo.lock` and rejects primitive crates). The SSH packet construction lives in a
checksum-pinned Graviola fork, not in a second hand-written ChaCha20 or
Poly1305. It is checked against 440 packets sealed by OpenSSH's own `chachapoly_crypt`, every
single-bit modification of a packet and tag, sequence-number binding, and the per-key nonce limit;
libFuzzer ran the open and round-trip targets for 4 minutes each (14.7 M and 8.1 M executions)
without a finding.

## Known limitations and accepted risks

- A writer supplied to `Connection::exec_stream` that never returns does not prevent the call
  from returning on timeout or interruption; its detached writer thread stays blocked until the write returns.

- Key and policy files are read at startup; revoking a key needs a restart.
- Pre-auth capacity is bounded per address and globally, not per network; a distributed attacker
  can still fill the 32 global slots for 15-45 s at a time.
- Only the immediate directory of `authorized_keys` (and of the accounts, `passwd` and `group`
  files) is permission-checked.
- A failed ECDSA P-256 host-key signature returns an empty signature (the client rejects it);
  Ed25519, the default host key type, cannot fail this way.
- The server does not initiate rekeying; the per-key packet limit (2^32-1) ends the connection
  before a nonce could repeat.
- Hooks and Git config in repositories are trusted code. A push cannot change them, but anyone
  who can write the repository directory on disk can run code as the server user.
- Fuzzing covers packet decoding (6.4 M executions in 4 minutes), the chacha construction, the
  authorized_keys line parser (12 M in 2 minutes), the Git command policy (5.8 M in 2
  minutes, asserting the program and repository stay inside the trusted directories), and the
  channel open/request/data/window/eof/close state machine (asserting the channel cap, exact
  packet-size honoring, unknown-ID rejection, close removal, and no permit leak).
  `.github/workflows/fuzz.yml` runs all six targets on pull requests, pushes, and nightly.
- No sanitizer run: the server crates contain no `unsafe` (`#![forbid(unsafe_code)]`); all
  `unsafe` is in Graviola, which is upstream's to test. An AddressSanitizer build on macOS arm64
  failed to link under the local toolchain.

## Blockers before calling it production-ready

1. A deployment guide for supervision, log handling, and key rotation, tested on a real host.
2. A first run of `release.yml` on GitHub (the workflow is written and checked locally but has
   never run), and signed releases; nothing has been published.

## Evidence

Not verified: a live GitHub session with the built client (`ssh -T git@github.com`, then a clone and
push of a private repository with a throwaway key) is an owner-run check, and no published release
has been downloaded and checked.

- The end-to-end suite (`test/e2e-git.sh`, 19 checks) passed on macOS arm64, on Linux arm64 and,
  on a native host with BMI1/AVX2, on Linux x86-64. Before release builds targeted the fleet CPU
  floor, the server refused to start with a clear message on an emulated x86-64 CPU without
  BMI1/AVX2. A floor build no longer does: CPUs below the floor (README, Hardware) are unsupported
  and the binary may stop with an illegal instruction before any check runs. Its startup CPU check
  stays, but `is_x86_feature_detected!` is a compile-time `true` for every feature the build
  targets, so the check cannot catch such a CPU; built with rustc 1.100.0 and
  `-C target-cpu=x86-64-v3 -C target-feature=+adx,+aes,+pclmulqdq`, a probe of `avx2` and `adx`
  links no run-time detection.
- Two clean `--no-cache` builds of the Linux arm64 server are bit-for-bit identical.

## Native client trust and settings

- **Unknown keys are refused.** `oxish` never prompts, never writes `known_hosts` and has no setting
  that accepts an unknown or changed host key; `StrictHostKeyChecking=no` and `accept-new` are errors.
- **Unusable `known_hosts` lines are skipped.** `@cert-authority` lines, unknown markers and malformed
  entries only ever add trust, so skipping them trusts less. A `@revoked` line that cannot be read
  makes the whole file an error, because skipping it would trust more. Only the one file is read:
  revocations in `/etc/ssh/ssh_known_hosts` have no effect.
- **Hashed names use SHA-1 because the file format does.** The small implementation in
  `client/src/hashed_host.rs` only finds the lines that name a host. Trust still needs the full key
  to match, so a SHA-1 collision gives a server nothing. All other cryptography is Graviola's.
- **Settings that cannot be honored are errors.** An ignored `ssh_config` keyword could be a
  restriction, such as `HostKeyAlgorithms` or `ProxyJump`, so an unsupported one that applies to the
  host stops the connection. A configuration file that somebody other than its owner can write, or
  that belongs to neither the user nor root, is refused.
- **Several identities may be offered.** Without `-i` or `--agent`, a server that rejects one key is
  offered the next, so it learns the public keys and receives signatures bound to its own session.
  Use `-i` or `IdentitiesOnly` to limit that. The agent is never forwarded.

## Native client cancellation

An interrupted running command receives a best-effort SSH TERM request. The client waits at most
two seconds, and never beyond the operation deadline, for an exit status or signal. Such a report
acknowledges that the server's command stopped; it does not establish what effects occurred or
that descendant processes stopped. A channel close alone is not an acknowledgement. Servers may
ignore the request (including OxiSH login mode), so absent an exit report the remote outcome remains
unknown and retrying may be unsafe.
