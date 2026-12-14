# Security & threat model

> Living document. The security foundation (Phase 1) is a **hard gate** — feature work does not start
> until it passes a focused crypto review.

## Threat model

- **In scope:** an attacker on the public internet; a passive eavesdropper on the LAN; an active
  on-LAN attacker attempting to join the group or seize input.
- **Out of scope:** an attacker who already knows the user's password; a malicious peer the user has
  explicitly trusted; physical access to an unlocked device.

## Internet isolation (requirement #4 — fully met)

The daemon enumerates interfaces and **binds only to RFC1918 (`10/8`, `172.16/12`, `192.168/16`) and
link-local addresses**, and rejects any connection whose remote address is not private. It never opens
a router/internet port and never uses UPnP, a relay, or any cloud service.

## Cross-device trust — CPace PAKE, one shared implementation

- Trust is bootstrapped with a **balanced PAKE: CPace** (CFRG-selected; IETF draft + test vectors),
  consuming the **password directly** (no shared salt, no transmittable derived key). A passive capture
  of the handshake **cannot be brute-forced offline** — the defining PAKE property.
- Implemented **once in Go**, shipped to Android via **gomobile/JNI** (no hand-rolled Kotlin crypto).
  The library is **vendored + frozen**; an explicit **HMAC key-confirmation** runs after the PAKE.
- On success, each device exchanges its long-term **Ed25519 self-signed cert** and **TOFU-pins** the
  peer's fingerprint into a per-group trust store. Reconnects use ordinary mTLS
  (`tls.Config.VerifyPeerCertificate`, no CA pool) without re-running the PAKE.

> Note: the earlier idea of a deterministic, email-salted "group key K" was **removed** — it was
> redundant given a PAKE and was the weakest, per-target-precomputable element.

## Local login

An **Argon2id verifier** (random per-device salt, OWASP-2025 params m=64 MiB/t=3/p=1) is stored in the
OS secret store (`zalando/go-keyring`; **encrypted-file fallback** for headless Linux; Android
`EncryptedSharedPreferences`/Keystore). Plaintext is never stored. The verifier is for local unlock
only and is never transmitted.

## Password policy (user-chosen)

- Minimum **6 characters, no maximum**.
- **Reject known-breached / dictionary passwords** (bundled offline top-N list).
- **Nudge ≥12-character passphrases** for KVM-capable groups.

## Online-guessing defense

**Global per-device** exponential backoff + hard-cap **lockout** (not per-IP — IPs are spoofable on a
LAN), with a defined unlock path.

## Remote input control is decoupled from group membership

Input injection is full machine takeover, so it is **not** granted by merely joining the group. The
*controlled* machine requires a **separate, explicit, on-screen, default-OFF "allow this device to
control my input" confirmation, per peer**. While being controlled it shows a tray indicator + audible
cue. A **mandatory emoji/word fingerprint confirmation** is shown on first add of any peer granted
file-write or input-control capability.

## Group lifecycle

A **group epoch counter** bumped on password change invalidates all prior TOFU pins. Per-peer
**revoke/forget** is supported, and every new peer join raises a notification.

## Privilege isolation (KVM)

A tiny **privileged helper** does only `uinput` open + **validated/clamped** event writes over a local
socket, constrained by seccomp/AppArmor. The network-facing daemon holds **no** device access and never
runs as root. One-time setup ships udev rules + `modules-load.d` (uinput) + a first-run preflight.

## Clipboard secret hygiene

PC↔PC clipboard auto-sync **skips password-manager / sensitive-flagged entries** by default, is
**text-only and size-capped**, and **never syncs the primary (middle-click) selection**. A global
toggle/pause is always available.

## Phase 1 review status & before-GA checklist

The Phase 1 auth foundation passed an adversarial multi-agent security review
(**verdict: pass-with-fixes**). No confirmed path lets a wrong password, MITM, or unpinned peer gain
trust, and no secret-disclosure path is reachable. The robustness fixes it surfaced are applied:
atomic writes for all state files (identity key, trust store, login), `group.Open` fails closed on
corruption, mandatory PAKE channel binding, PAKE password self-normalization, cert/key match on load,
re-pin preserves input-control grants, persisted-lockout clamping.

Still required **before GA** (not blockers for continued development):

- **Replace `filippo.io/cpace`.** It implements the unaudited draft-haase-cpace-01 (2021) with
  deviations from final CFRG CPace. Acceptable now only because the handshake is channel-bound and
  gated by a mandatory HMAC key-confirmation — but this PAKE is the sole barrier behind a
  6-char-minimum password. Swap to an RFC-aligned implementation with **injectable randomness** (for
  deterministic Go↔Kotlin golden vectors) and obtain a focused crypto review.
- **Wire `Lockout` into the PAKE acceptor.** Local login uses it; the network pairing endpoint (when
  built) MUST call `Lockout.Allowed()`/`Fail()` per attempt as a single global-per-device counter
  (LAN source IPs are spoofable), or an on-LAN attacker gets unlimited online guesses.
- **Enforce the trust boundary structurally** in the daemon: one server middleware calling
  `transport.AuthorizePeer` on every route except pairing; always build the listener via
  `transport.LANListener` bound to private interfaces (never `0.0.0.0`); derive the channel binding
  only **after** `tls.Handshake()` returns and propagate its error.
- **Defense-in-depth for the CPace swap:** the confirmation MAC currently binds context
  (email/epoch/channel-binding) only transitively via the CPace-derived key. Before swapping
  libraries, fold the context digest directly into the confirmation MAC / HKDF info and add a test
  asserting the MAC changes when the context changes.
