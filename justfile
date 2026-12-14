# Interconnect dev tasks — run `just <recipe>`. (https://github.com/casey/just)
set shell := ["bash", "-uc"]

go := env_var_or_default("HOME", "") / ".local/go/bin/go"

# List recipes
default:
    @just --list

# Build the PC daemon into ./dist
pc-build:
    {{go}} build -o dist/interconnectd ./cmd/interconnectd

# Build and run the PC daemon
pc-run: pc-build
    ./dist/interconnectd

# Vet + test the Go code
pc-check:
    {{go}} vet ./...
    {{go}} test ./...

# Tidy go.mod / go.sum
tidy:
    {{go}} mod tidy

# Build the Android debug APK (requires Android SDK + local.properties)
android-build:
    cd android && ./gradlew assembleDebug

# One-time KVM device setup helper (prints the commands you must run with sudo)
kvm-preflight:
    @echo "sudo modprobe uinput"
    @echo "echo uinput | sudo tee /etc/modules-load.d/uinput.conf"
    @echo "sudo usermod -aG input $USER   # then log out/in"
