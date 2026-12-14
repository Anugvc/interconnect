# Architecture

> Living document. Mirrors the approved plan (`~/.claude/plans/curried-growing-marshmallow.md`).

## The trust group is the spine

Everything keys off a shared **email + password**. Devices that hold the same credentials prove it to
each other with a **balanced PAKE (CPace)** and then trust each other's pinned certificates over mTLS.
There is no server, no internet, and no manual pairing.

## Role matrix

| Device | Login | Discovery | mTLS server | mTLS client | Android→PC recv | PC↔PC sync | KVM |
|---|---|---|---|---|---|---|---|
| **Android** | ✅ | browse (lazy, at send-time) | — | ✅ | — | — | — |
| **Linux PC** | ✅ | advertise + browse | ✅ | ✅ | ✅ | ✅ | master or controlled |
| **Windows PC** | ✅ | advertise | ✅ | — | ✅ | — | — |

- **Linux PCs** are symmetric peers (both server and client).
- **Android** is sender-only — it never serves and never participates in KVM or PC↔PC sync.
- **Windows** is an Android→PC receiver only (KVM and PC↔PC sync are Linux-only).
- **KVM "master"** is a transient per-session role any Linux peer can assume.

## Discovery

- PCs advertise **and** browse `_interconnect._tcp` (mDNS, `grandcat/zeroconf`). The TXT record carries a
  non-identifying `groupTag`, `caps`, `version`, and `epoch`. A `PeerRegistry` keyed by a persisted
  random device-id tracks peers; liveness via zeroconf goodbye + jittered `GET /api/v1/info` probes.
- Android discovers **on-demand at send-time only** (`NsdManager`) — no continuous discovery, so no Doze
  / foreground-service battery cost.
- mDNS-hostile networks (AP isolation): manual peer-IP add, still gated by the same trust.

## Transport

- A **single mTLS HTTP/2 listener** per PC handles request/response flows (info, clipboard, file, sync).
- **KVM input** rides a **persistent HTTP/2 stream (or WebSocket upgrade) on the same listener/port** —
  no separate QUIC port. Reliable + ordered (a lost key-up = stuck modifier). Compact binary frames.

## Module map (`internal/`)

- `auth/` — `pake` (CPace), `identity` (Ed25519 self-signed cert), `group` (TOFU trust store, epoch, lockout).
- `config/` — config + secret store (OS keyring, encrypted-file fallback).
- `discovery/` — zeroconf advertise + browse, group tag, caps.
- `transport/` — mTLS HTTP/2 server + client, `VerifyPeerCertificate` trust hook.
- `clipboard/` — `receiver` (Android→PC set), `sync` (Linux bidir + loop suppression), `watcher` (wl-paste/X11).
- `files/` — `receiver`, `sync` (client half).
- `inputkvm/` — `backend` (uinput | libei), `capture` (+ edge detect), `inject`, `session`, `helper` (privileged).
- `tray/`, `hotspot/`, `api/` (endpoint constants, DTOs, header names).

The standalone privileged uinput helper lives in `helper/`. The gomobile-built shared crypto core for
Android lives in `mobile/`.
