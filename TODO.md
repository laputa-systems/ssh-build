Prefix: SSHB
Next: 11

### SSHB-4 · P1 · Login-mode OxiSH server with privilege-separated sessions

- **Area:** server
- **Where:** `vendor/oxish` through `patches/oxish`
- **Problem:** Login mode and its privilege-separated `oxish-session` are implemented and tested on Linux musl. On Asterinas, Laputa's `ssh-login` case fails at the terminal window change because Laputa's kernel pin `2c23992d3` lacks two fork fixes, `7fcd207a1` and `20f901216`; it passes with them applied.
- **Recommendation:** Move Laputa's Asterinas pin to `20f901216` or later, run `infra/asterinas/qualify.xsh -- ssh-login --backend both` there, and record the pass in `docs/interactive.md` phase 3.
- **Fix with:** none
- **Effort:** L
- **Design:** [phase 3](docs/interactive.md#3-login-mode-server-sshb-4)

### SSHB-8 · P4 · Graviola-backed OpenSSH interop peer (parked)

- **Area:** test peer
- **Where:** `patches/openssh-peer/`, `test/openssh-*-parity.c` on branches `feat/graviola-openssh-peer` (AES-GCM, draft #30), `feat/graviola-openssh-x25519` (#31), `feat/graviola-openssh-ed25519` (#32) and `feat/graviola-openssh-chachapoly` (`bdbf72e`, ChaCha20-Poly1305, no PR); Graviola C facade on graviola `feat/openssh-gcm-ffi` through `feat/openssh-strict-chacha` (graviola drafts #16 to #18)
- **Problem:** The adapters replace the peer OpenSSH's crypto with Graviola and pass differential parity tests against the LibreSSL peer, but no peer build uses them and full sshd interop never ran. Stuff's STUF-148 ledger (coordinator decision of 2026-12-05, owner may overrule) keeps the libcrypto-linked Alpine `openssh-server` fixtures and big-pile-of-zig's LibreSSL OpenSSH peer as independent interop peers, so nothing needs this peer now.
- **Recommendation:** Resume only if the owner overrules that decision. Then wire the patches into a peer build, run full sshd interop against the owned clients, and integrate graviola's strict Ed25519 change before promoting #18.
- **Fix with:** none
- **Effort:** M

### SSHB-9 · P3 · The OxiSH client cannot decrypt private keys

- **Area:** client
- **Where:** `client/src/auth.rs` (`load_key`)
- **Problem:** An encrypted OpenSSH key file works only while an ssh-agent holds it, and the oxish archive has no agent. Decryption needs bcrypt-pbkdf (Blowfish and SHA-512) and AES-256-CTR, and Graviola offers neither bcrypt-pbkdf nor CTR mode.
- **Recommendation:** Wait for a consumer that has no agent. Then add bcrypt-pbkdf and AES-256-CTR to the owned Graviola fork, not to this crate, and prompt on `/dev/tty` only when `BatchMode` is not set.
- **Fix with:** none
- **Effort:** M

### SSHB-10 · P3 · Retire the OpenSSH client archive

- **Area:** release
- **Where:** `Dockerfile`, `Makefile`, `sources.lock.json`, `patches/openssh`
- **Problem:** ssh-build still builds and releases the OpenSSH 10.6p1 client archive. Three things keep it: Stuff (`fleet/policy/tools-lock.toml` `[tools.ssh]`, `fleet/policy/owned-tools.toml` and its published image) and usr (`tools/sync/sync_archive_tools.xsh`) install it; the oxish archive has no `ssh-agent` or `ssh-add`; and no record shows the OxiSH client qualified for daily use on macOS and Linux.
- **Recommendation:** Decide whether an owned agent replaces `ssh-agent` and `ssh-add` or the platform's agent is enough. Record a daily-use qualification of the OxiSH client on macOS and Linux, move Stuff and usr to the oxish archive, then remove the OpenSSH build, its sources lock entry and its patches.
- **Fix with:** none
- **Effort:** L
- **Design:** [phase 6](docs/interactive.md#6-laputa-consumes-ssh-build-dropbear-removed)
