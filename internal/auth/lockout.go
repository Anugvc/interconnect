package auth

import (
	"sync"
	"time"
)

// LockoutConfig controls the exponential-backoff lockout used to throttle
// repeated authentication failures.
type LockoutConfig struct {
	FreeTries int           // failures allowed before any delay kicks in
	Base      time.Duration // first lockout duration after FreeTries is exceeded
	Max       time.Duration // cap on a single lockout duration
}

// DefaultLockoutConfig is used for local login and for the network PAKE acceptor.
//
// For the network acceptor this is intentionally a SINGLE global-per-device
// counter, not per-source-IP: source addresses are trivially spoofable/rotatable
// on a LAN, so a per-IP scheme would let an attacker grind the weak password by
// rotating IPs. The cost is that a malicious LAN device can lock out legitimate
// new peers; that is the accepted trade-off (a hostile device already on your
// LAN is the documented residual risk), and the lockout decays over time.
var DefaultLockoutConfig = LockoutConfig{
	FreeTries: 3,
	Base:      1 * time.Second,
	Max:       15 * time.Minute,
}

// Lockout is a thread-safe failure counter with exponential backoff. It is used
// both for the local login screen and (later) for the PAKE handshake acceptor.
type Lockout struct {
	mu          sync.Mutex
	cfg         LockoutConfig
	now         func() time.Time
	failures    int
	lockedUntil time.Time
}

// NewLockout returns a Lockout using the wall clock.
func NewLockout(cfg LockoutConfig) *Lockout {
	return &Lockout{cfg: cfg, now: time.Now}
}

// Restore returns a Lockout seeded with persisted state (e.g. loaded from
// login.json) so a restart cannot reset an in-progress backoff. A persisted
// lock is clamped to at most now+Max so a corrupt/backed-up far-future
// timestamp (no NTP on a LAN) can't lock the user out indefinitely; Fail never
// produces a value beyond now+Max, so this is lossless for legitimate backoff.
func Restore(cfg LockoutConfig, failures int, lockedUntil time.Time) *Lockout {
	if failures < 0 {
		failures = 0
	}
	if cap := time.Now().Add(cfg.Max); lockedUntil.After(cap) {
		lockedUntil = cap
	}
	return &Lockout{cfg: cfg, now: time.Now, failures: failures, lockedUntil: lockedUntil}
}

// Allowed reports whether an attempt is permitted now. If not, it returns the
// remaining wait.
func (l *Lockout) Allowed() (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if t.Before(l.lockedUntil) {
		return false, l.lockedUntil.Sub(t)
	}
	return true, 0
}

// Fail records a failed attempt and extends the lockout with exponential
// backoff once FreeTries is exceeded.
func (l *Lockout) Fail() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failures++
	if l.failures <= l.cfg.FreeTries {
		return
	}
	d := l.cfg.Base
	for i := 0; i < l.failures-l.cfg.FreeTries-1 && d < l.cfg.Max; i++ {
		d *= 2
	}
	if d > l.cfg.Max {
		d = l.cfg.Max
	}
	l.lockedUntil = l.now().Add(d)
}

// Success clears the failure state.
func (l *Lockout) Success() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failures = 0
	l.lockedUntil = time.Time{}
}

// Snapshot returns the persistable state.
func (l *Lockout) Snapshot() (failures int, lockedUntil time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failures, l.lockedUntil
}
