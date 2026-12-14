# Interconnect

Link your own devices over the local network. Send clipboard text and files from an Android phone to a
PC, keep clipboards and files in sync between Linux PCs, and control several Linux PCs with one
keyboard and mouse.

Devices find and trust each other when you sign in on each one with the same email and password.
Nothing goes through the internet: there is no server, no cloud account and no pairing step.

> **Status: early development, not ready for use.** The security foundation (Phase 1) is written and
> tested as libraries, but the daemon doesn't use it yet, so devices can't connect to each other. The
> Android app has placeholder screens only. See [Roadmap](#roadmap).

## Planned features

| Feature | Between | Platforms |
|---|---|---|
| Clipboard share | Android → PC | Android to Linux or Windows |
| File share | Android → PC | Android to Linux or Windows |
| Clipboard and file sync | PC ↔ PC, both ways | Linux only |
| Shared keyboard and mouse (KVM) | One PC controls the others | Linux only |
| Join the phone's hotspot in one click *(stretch goal)* | PC → phone | Linux or Windows, Android |

## How it works

This is the design. The [Roadmap](#roadmap) says which parts are built.

1. **Sign in.** You enter the same email and password on each device. Local login checks the password
   against an Argon2id hash. The device's private key is kept in the OS keyring (GNOME Keyring,
   KWallet or Windows Credential Manager), or in an AES-256-GCM encrypted file on systems without one.
2. **Discovery.** Devices announce themselves on the LAN over mDNS (`_interconnect._tcp`) with a group
   tag derived from the password, so devices in the same group can spot each other without revealing it.
3. **Handshake.** Two devices prove they know the same password using CPace, a balanced PAKE. The
   password is never sent, and someone recording the traffic can't brute-force it offline. An HMAC
   key-confirmation step catches a wrong password or a man-in-the-middle.
4. **Trust.** Each device has its own Ed25519 certificate. After a successful handshake, the two
   devices pin each other's certificate fingerprint and talk over mutual TLS from then on. The
   handshake is bound to the TLS channel, so an attacker relaying the connection fails it.
5. **Password change.** Changing the password moves the group to a new epoch and clears every pin, so
   each device has to join again.

Safety rules built into the design:

- **LAN only.** The daemon accepts only loopback, private (RFC 1918 / RFC 4193) and link-local
  addresses, and never opens a port to the internet or on the router.
- **Keyboard and mouse control is opt-in.** It is off by default for every peer and needs on-screen
  confirmation. Being in the group is not enough to take over a machine's input.
- **Guessing is throttled.** Repeated wrong passwords trigger a lockout that grows longer each time.
  Passwords must be at least 6 characters and are checked against a list of common passwords.

The full threat model is in [docs/security.md](docs/security.md).

## Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Repo, docs, toolchain, stub daemon, Android project skeleton | Done |
| 1 | Security foundation: CPace handshake, local login, device certificates, trust store, lockout, password policy | Implemented and tested; security review pending |
| 2 | LAN discovery with the group tag | In progress |
| 3 | Android login; Android → PC clipboard and file share | Planned |
| 4 | PC ↔ PC clipboard and file sync (Linux) | Planned |
| 5 | Shared keyboard and mouse (Linux) | Planned |
| 6 | Hotspot join, final hardening, security sign-off | Planned |

Phase 1 is a hard gate: feature work starts only after it passes a security review. Details for each
phase are in [docs/phasing.md](docs/phasing.md).

## Requirements

**PC daemon**

- Go 1.26.4 or newer
- Linux or Windows
- From Phase 3: on Linux, `wl-clipboard` (Wayland) or `xclip` (X11) for clipboard access
- From Phase 5: on Linux, the `uinput` kernel module and membership of the `input` group.
  `just kvm-preflight` prints the commands to set this up.

**Android app**

- Android Studio with Android SDK 35 and JDK 17
- Runs on Android 8.0 (API 26) and newer

## Build and test

```sh
git clone https://github.com/Anugvc/interconnect.git
cd interconnect

go build -o dist/interconnectd ./cmd/interconnectd
./dist/interconnectd --version   # prints e.g. interconnectd 0.0.0-phase0 (linux/amd64, go1.26.4)
./dist/interconnectd             # runs until Ctrl+C; it does nothing else yet

go vet ./...
go test ./...
```

The [`justfile`](justfile) has shortcuts for these (`just pc-build`, `just pc-run`, `just pc-check`).
It runs Go from `~/.local/go/bin/go`, so if Go is installed somewhere else, use the commands above.

**Android:** open the `android/` folder in Android Studio and run the `app` configuration.
`just android-build` won't work from a fresh clone yet, because the Gradle wrapper script (`gradlew`)
isn't committed.

## Where data is stored

Settings live in the per-user config folder, which is created readable by your user only:

- Linux: `~/.config/interconnect`
- Windows: `%AppData%\interconnect`

It holds a random device ID, the login record (the password hash) and the trust store of pinned peers. Secrets such as the device's private key go to the
OS keyring, or to the encrypted fallback file described above.

## Project layout

```
cmd/interconnectd/       PC daemon entry point (Linux and Windows)
internal/api/            Protocol constants: mDNS service type, endpoints, headers
internal/auth/           Local login, Argon2id verifier, lockout, password policy
internal/auth/pake/      CPace handshake and key confirmation
internal/auth/identity/  Device Ed25519 key and self-signed certificate
internal/auth/group/     Trust store: pinned peers, group epoch, input-control flag
internal/transport/      Mutual TLS, channel binding, message framing, LAN-only checks
internal/secret/         OS keyring storage with encrypted-file fallback
internal/config/         Config folder and device ID
internal/atomicfile/     Atomic file writes
android/                 Android app (Kotlin), placeholder screens for now
docs/                    Architecture, protocol, security model, roadmap
```

## Documentation

- [Architecture](docs/architecture.md): roles of each device and how the pieces fit together
- [Protocol](docs/protocol.md): mDNS records, HTTP endpoints and headers
- [Security](docs/security.md): threat model and defences
- [Phasing](docs/phasing.md): roadmap and the checks each phase must pass

## License

MIT. See [LICENSE](LICENSE).
