# Protocol (v1 draft)

> Living document. Endpoints are additive; older/Android clients ignore unknown headers.

## mDNS / DNS-SD

- Service type: `_interconnect._tcp`, port = the mTLS HTTP/2 port.
- Instance name: **randomized per install** (never a hostname/username/email).
- TXT records:
  - `gt`   — group tag = `base32(HMAC(slowhash(password) ⊕ fixed-app-pepper, "interconnect-group-tag-v1")[:12])`
  - `caps` — comma list from `{clipboard, file, kvm, sync}`
  - `ver`  — protocol version
  - `epoch`— group epoch (bumped on password change to invalidate old TOFU pins)
  - `dev`  — device-id (random UUID, persisted)

## HTTP endpoints (mTLS, over the trust group)

| Method & path | Purpose | Notes |
|---|---|---|
| `GET /api/v1/info` | identity / liveness | `{name, deviceId, version, caps, epoch, fingerprint}` |
| `POST /api/v1/pake` | CPace handshake messages | establishes session + key-confirmation, then TOFU-pins certs |
| `POST /api/v1/clipboard` | push clipboard text | `text/plain; charset=utf-8`, size-capped |
| `GET  /api/v1/clipboard` | late-joiner pull current shared clipboard | optional |
| `POST /api/v1/file` | streamed file upload | raw body, `io.Copy` → temp → atomic rename |
| `GET  /api/v1/kvm/stream` | upgrade to persistent input-event stream | HTTP/2 stream / WebSocket; gated by input-control opt-in |

### Headers

- File: `X-Filename` (URL-encoded, sanitized — no path separators), `Content-Length`, optional `X-Content-SHA256` (verified before rename).
- Clipboard (PC↔PC sync): `X-Origin-Device`, `X-Clip-Hash` (SHA-256), `X-Clip-Seq` (Lamport clock per device-id), `Content-Type`.

## KVM input wire frame

Length-prefixed binary, **no JSON on the hot path**:

```
{ seq: uint32, type: uint8, code: uint16, value: int32 }
```

- `type`/`code` mirror Linux evdev (`EV_KEY`/`EV_REL`/`EV_ABS`, key/rel codes). Keycodes are forwarded at
  the hardware level; the controlled compositor applies its own layout (requires matching layouts — see
  [security.md](security.md)).
- Pointer deltas are coalesced per network tick; key events are sent immediately, unbatched.
- On disconnect the receiver **synthesizes key-up for all held keys/buttons** (release-all).

## Clipboard loop suppression

Three layers, applied together: origin device-id tag (suppress re-broadcast of just-applied content) +
SHA-256 LRU dedup + a post-set suppression window (ignore the watcher's self-trigger after `wl-copy`).
Convergence uses the Lamport `X-Clip-Seq` (last-writer-wins), never wall-clock time.
