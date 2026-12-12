Prefix: SSHB
Next: 9

### SSHB-4 · P1 · Login-mode OxiSH server with privilege-separated sessions

- **Area:** server
- **Where:** `vendor/oxish` through `patches/oxish`
- **Problem:** Login mode and its privilege-separated `oxish-session` are implemented and tested on Linux musl; qualification on Asterinas has not run.
- **Recommendation:** Run the login-mode server on Asterinas (PTY, `setgroups`, `setuid`) and record the result in `docs/interactive.md` phase 3.
- **Fix with:** none
- **Effort:** L
- **Design:** [phase 3](docs/interactive.md#3-login-mode-server-sshb-4)

### SSHB-7 · P2 · Laputa consumes the oxish archive and removes Dropbear

- **Area:** Laputa integration
- **Where:** Laputa
- **Problem:** Laputa needs to consume the oxish archive and replace Dropbear.
- **Recommendation:** Migrate Laputa as described in the design. Depends on SSHB-4.
- **Fix with:** none
- **Effort:** L
- **Design:** [phase 6](docs/interactive.md#6-laputa-consumes-ssh-build-dropbear-removed-sshb-7)

### SSHB-8 · P4 · Graviola-backed OpenSSH interop peer (parked)

- **Area:** test peer
- **Where:** `patches/openssh-peer/`, `test/openssh-*-parity.c` on branches `feat/graviola-openssh-peer` (AES-GCM, draft #30), `feat/graviola-openssh-x25519` (#31), `feat/graviola-openssh-ed25519` (#32) and `feat/graviola-openssh-chachapoly` (`bdbf72e`, ChaCha20-Poly1305, no PR); Graviola C facade on graviola `feat/openssh-gcm-ffi` through `feat/openssh-strict-chacha` (graviola drafts #16 to #18)
- **Problem:** The adapters replace the peer OpenSSH's crypto with Graviola and pass differential parity tests against the LibreSSL peer, but no peer build uses them and full sshd interop never ran. Stuff's STUF-148 ledger (coordinator decision of 2026-12-05, owner may overrule) keeps the libcrypto-linked Alpine `openssh-server` fixtures and big-pile-of-zig's LibreSSL OpenSSH peer as independent interop peers, so nothing needs this peer now.
- **Recommendation:** Resume only if the owner overrules that decision. Then wire the patches into a peer build, run full sshd interop against the owned clients, and integrate graviola's strict Ed25519 change before promoting #18.
- **Fix with:** none
- **Effort:** M
