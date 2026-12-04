Prefix: SSHB
Next: 8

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
