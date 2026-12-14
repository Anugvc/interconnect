// Package api holds protocol-wide constants shared across the daemon and tools:
// the mDNS service type, HTTP endpoint paths, custom header names, and TXT keys.
// See docs/protocol.md.
package api

// Version is the daemon/protocol version. Phase 0 placeholder.
const Version = "0.0.0-phase0"

// ServiceType is the mDNS/DNS-SD service advertised and browsed on the LAN.
const ServiceType = "_interconnect._tcp"

// HTTP endpoint paths.
const (
	PathInfo      = "/api/v1/info"
	PathPake      = "/api/v1/pake"
	PathClipboard = "/api/v1/clipboard"
	PathFile      = "/api/v1/file"
	PathKVMStream = "/api/v1/kvm/stream"
)

// Custom HTTP header names.
const (
	HeaderFilename     = "X-Filename"
	HeaderContentSHA   = "X-Content-SHA256"
	HeaderOriginDevice = "X-Origin-Device"
	HeaderClipHash     = "X-Clip-Hash"
	HeaderClipSeq      = "X-Clip-Seq"
)

// mDNS TXT record keys.
const (
	TXTGroupTag = "gt"
	TXTCaps     = "caps"
	TXTVersion  = "ver"
	TXTEpoch    = "epoch"
	TXTDeviceID = "dev"
)

// Capability flags advertised in the caps TXT record.
const (
	CapClipboard = "clipboard"
	CapFile      = "file"
	CapKVM       = "kvm"
	CapSync      = "sync"
)
