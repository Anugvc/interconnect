# Phasing

Each phase is independently testable. **Security (Phase 1) is a hard gate** before feature work.

- **Phase 0 — Scaffolding & toolchain** *(current)*: repo + docs + Go module + tray-stub daemon that
  builds/runs + Android Gradle skeleton + `justfile`. Measure idle CPU/RAM baseline.
- **Phase 1 — Auth & security foundation (HARD GATE):** CPace (Go core + golden vectors), local login
  (Argon2id verifier + secret store + headless fallback), Ed25519 membership certs,
  `VerifyPeerCertificate` + TOFU store, group epoch + revoke, global-per-device lockout, password
  policy (min 6 + breached-list + passphrase nudge), HMAC key-confirmation. *Gate: crypto review.*
- **Phase 2 — Discovery with group tag:** advertise + browse, TXT tag/caps/epoch, pre-filter; lazy
  Android-discovery spec.
- **Phase 3 — Android login migration + Android→PC flows:** replace QR with login; gomobile PAKE
  `.aar`; one-tap tile → transparent Activity → `POST /clipboard`; share-sheet streamed `POST /file`;
  PC clipboard-set backends (`wl-copy`/`xclip`/`clip.exe`).
- **Phase 4 — PC↔PC clipboard + file sync (Linux):** tiered watcher, 3-layer loop suppression + Lamport
  clock, secrets-skip, peer picker, atomic landing + notification.
- **Phase 5 — KVM epic (Linux):** (a) evdev-capture + uinput-inject spikes; (b) event model + wire
  frames + release-all-on-disconnect; (c) transport over the mTLS stream + input-control opt-in +
  out-of-process watchdog + privileged helper; (d) virtual-screen layout + edge-switching; (e)
  hotplug/layout-strategy/escape-hotkey/rate-clamp hardening + udev/modules + preflight; (f) optional
  libei/portal backend behind the interface.
- **Phase 6 — Hotspot stretch + final hardening:** Local-Only Hotspot + `nmcli`/`netsh` + restore;
  lockout tuning, idle-power benchmark, fingerprint UX, security review sign-off.

## Verification gates

- **Auth:** same email+password → auto-trust + mTLS; wrong password rejected + locked out; captured
  handshake non-offline-brute-forceable; no plaintext in secret store; epoch bump invalidates pins.
- **Android→PC:** copy + tap → PC clipboard + notification; large file → atomic land, checksum matches,
  RAM flat; no always-on Android service.
- **PC↔PC:** copy on A → appears on B (no A→B→C→A echo); secrets skipped; file A→B atomic + notify; idle
  ≈ baseline.
- **KVM:** edge-cross → control transfers; correct chars (matched layout); killing remote / pulling
  network never bricks the master keyboard; unauthorized peer cannot inject; preflight explains missing
  uinput module/group.
- **Release gates:** security review sign-off + idle-power benchmark.
