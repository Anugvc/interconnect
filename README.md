# Interconnect

A **LAN-only, internet-isolated** suite that links your devices once you log in with the same
email + password. No cloud, no accounts, no pairing dance — and it **never opens an internet port**.

> Status: **Phase 0 — scaffolding.** Nothing is functional yet. See [docs/phasing.md](docs/phasing.md)
> for the roadmap and the approved plan at `~/.claude/plans/curried-growing-marshmallow.md`.

## Features

| # | Capability | Direction | Platforms |
|---|---|---|---|
| 1 | Clipboard share | Android → PC | Android → Win/Linux |
| 2 | File share | Android → PC | Android → Win/Linux |
| 3 | Clipboard + file sync | PC ↔ PC (bidirectional) | **Linux only** |
| 4 | KVM / input-leap (one keyboard+mouse controls other PCs) | master → controlled | **Linux only** |
| 5 | One-click join phone hotspot *(stretch)* | PC → phone AP | Linux/Win → Android |

Auth for all of the above: **email + password login, saved locally.** Enter the same credentials on
any device and it auto-joins the trust group on the LAN.

## How it stays safe

- **Never reaches the internet.** The daemon binds to RFC1918 / link-local addresses only and never
  opens a router/internet port.
- **No password on the wire.** Cross-device trust uses a **balanced PAKE (CPace)** — a passive
  network capture cannot brute-force the password offline.
- **mutual TLS** with TOFU-pinned, password-derived device certificates.
- **Remote input control is opt-in per peer** (default OFF, on-screen confirmation) — joining the
  group is *not* enough to seize your keyboard.

See [docs/security.md](docs/security.md) for the full threat model.

## Layout

- `cmd/interconnectd/` — the PC tray daemon (Linux + Windows), single Go binary.
- `helper/` — tiny privileged uinput helper (Linux KVM); the network daemon holds no device access.
- `internal/` — daemon subsystems: `auth` (login, CPace, identity, group trust), `discovery`,
  `transport`, `clipboard`, `files`, `inputkvm`, `tray`, `hotspot`, `config`, `api`.
- `android/` — the Kotlin sender app (login, discovery, clipboard tile, file share-sheet).
- `mobile/` — Go core compiled to an Android `.aar` via gomobile (shared PAKE/crypto).
- `proto/` — KVM event + sync message schemas.
- `docs/` — architecture, protocol, security, phasing.

## Dev setup

**PC daemon (Go):**
- Go is installed user-locally at `~/.local/go` (added to PATH in `~/.bashrc`). Verify: `go version`.
- Clipboard runtime dep on Linux (needed from the clipboard phase on): `sudo apt install wl-clipboard xclip`.

**Android app:** install Android Studio + SDK (GUI). The Gradle project lives in `android/`.

## Build & run

With [`just`](https://github.com/casey/just) (optional): `just pc-build`, `just pc-run`.
Without it: `go build ./cmd/interconnectd && ./interconnectd`.

## License

MIT — see [LICENSE](LICENSE).
