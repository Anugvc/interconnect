// Package group is the TOFU trust store. After a successful PAKE handshake a
// peer's certificate fingerprint is pinned here; thereafter the peer is
// authenticated by mutual TLS against this pinned set (no CA).
//
// Two security features beyond plain pinning:
//   - Group epoch: bumped on password change, which clears all pins so old
//     devices must re-establish trust under the new epoch.
//   - Per-peer input-control flag: KVM input authority is decoupled from group
//     membership and defaults OFF; it must be explicitly granted per peer.
package group

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/caplagroup/interconnect/internal/atomicfile"
)

// ErrNotTrusted is returned when a fingerprint is not pinned.
var ErrNotTrusted = errors.New("peer not in trust store")

// Peer is a pinned trust-group member.
type Peer struct {
	DeviceID            string    `json:"device_id"`
	Fingerprint         string    `json:"fingerprint"` // hex SHA-256 of cert DER
	Name                string    `json:"name,omitempty"`
	Caps                []string  `json:"caps,omitempty"`
	AddedAt             time.Time `json:"added_at"`
	InputControlAllowed bool      `json:"input_control_allowed"`
}

// Store is the on-disk trust store (group.json), safe for concurrent use.
type Store struct {
	mu    sync.Mutex
	path  string
	epoch uint64
	peers map[string]*Peer // keyed by fingerprint
}

type persisted struct {
	Epoch uint64           `json:"epoch"`
	Peers map[string]*Peer `json:"peers"`
}

// Open loads the trust store from dir, creating a fresh one (epoch 1) if absent.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "group.json"), epoch: 1, peers: map[string]*Peer{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.save()
	}
	if err != nil {
		return nil, fmt.Errorf("read group.json: %w", err)
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parse group.json: %w", err)
	}
	// Fail closed on a corrupt store rather than silently collapsing trust:
	// save() always writes epoch >= 1, so a parsed epoch of 0 means corruption
	// (e.g. a torn write that left "{}"). Refuse to start so the operator notices
	// instead of the daemon coming up with an empty pin set.
	if p.Epoch == 0 {
		return nil, fmt.Errorf("group.json is corrupt (missing epoch); refusing to start to avoid silent trust-group collapse")
	}
	s.epoch = p.Epoch
	if p.Peers != nil {
		s.peers = p.Peers
	}
	return s, nil
}

// Epoch returns the current group epoch.
func (s *Store) Epoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// Pin adds or updates a peer (trust-on-first-use after a successful PAKE).
func (s *Store) Pin(p Peer) error {
	if p.Fingerprint == "" {
		return errors.New("cannot pin peer with empty fingerprint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.peers[p.Fingerprint]; ok {
		// Re-pin preserves fields managed elsewhere: input-control is granted
		// only via SetInputControl, and the original add time stands. This keeps
		// a re-pin from silently revoking a prior KVM input-control grant.
		p.InputControlAllowed = existing.InputControlAllowed
		p.AddedAt = existing.AddedAt
	}
	if p.AddedAt.IsZero() {
		p.AddedAt = time.Now()
	}
	cp := p
	s.peers[p.Fingerprint] = &cp
	return s.save()
}

// Trusted returns the pinned peer for a fingerprint, if any.
func (s *Store) Trusted(fingerprint string) (*Peer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.peers[fingerprint]
	if !ok {
		return nil, false
	}
	cp := *p
	return &cp, true
}

// Revoke removes a pinned peer.
func (s *Store) Revoke(fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.peers[fingerprint]; !ok {
		return ErrNotTrusted
	}
	delete(s.peers, fingerprint)
	return s.save()
}

// SetInputControl grants or revokes KVM input-control authority for a peer.
func (s *Store) SetInputControl(fingerprint string, allowed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.peers[fingerprint]
	if !ok {
		return ErrNotTrusted
	}
	p.InputControlAllowed = allowed
	return s.save()
}

// InputControlAllowed reports whether a peer may control local input. Defaults
// to false for any unknown or un-granted peer.
func (s *Store) InputControlAllowed(fingerprint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.peers[fingerprint]
	return ok && p.InputControlAllowed
}

// BumpEpoch increments the epoch and clears all pins (called on password
// change). Returns the new epoch.
func (s *Store) BumpEpoch() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	s.peers = map[string]*Peer{}
	return s.epoch, s.save()
}

// Peers returns a snapshot of all pinned peers.
func (s *Store) Peers() []Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, *p)
	}
	return out
}

// save persists the store. The caller must hold s.mu (except during Open).
func (s *Store) save() error {
	b, err := json.MarshalIndent(persisted{Epoch: s.epoch, Peers: s.peers}, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(s.path, b, 0o600)
}
