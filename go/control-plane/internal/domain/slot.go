// Package domain holds the queue vocabulary of the farm control plane.
//
// A slot is one unit of operator work: an account clone that lives inside one
// instance, with a stable full name and a done/hold mark. The vocabulary is
// deliberately independent of the runtime — slots outlive instance restarts, and
// an instance never owns a slot's identity. That is what makes the same model
// survive a move from MuMu to Redroid without losing a single mark.
package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// SlotID identifies one queue slot for the lifetime of the farm.
//
// Derived from the account and the clone path, so the same slot always has the
// same id even after the instance is recreated.
type SlotID string

// AccountID is the 16-digit account number without spaces and without the clone
// suffix. Several slots may share one AccountID — they are clones.
type AccountID string

// Slot is one row of the operator queue.
type Slot struct {
	// ID is stable across restarts.
	ID SlotID
	// Account is the owning account; clones share it.
	Account AccountID
	// Clone is the clone path, "" for the original profile.
	Clone string
	// FullName is the operator identity, unique for the history of the farm.
	FullName string
	// CreatedAt is when the profile was created upstream.
	CreatedAt time.Time
	// Done marks the slot as processed.
	Done bool
	// DoneAt is when it was marked; nil when not done.
	DoneAt *time.Time
	// Hold excludes the slot from automation until an operator clears it.
	Hold bool
	// Link is free-form operator data (task link); never interpreted here.
	Link string
	// Missing means the instance behind the slot is gone; the row is kept.
	Missing bool
}

// NewSlotID builds the stable id for an account clone.
func NewSlotID(account AccountID, clone string) SlotID {
	return SlotID(string(account) + clone)
}

// SplitClone splits a profile name into the account and the clone path.
//
// Upstream names look like "2203 8302 9226 0586" and clones append "-1",
// "-1-7", "-1-7-5"; the account itself never contains a dash. A dangling dash or
// a non-numeric segment is a malformed profile name, not a clone.
func SplitClone(raw string) (string, string, error) {
	compact := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	if compact == "" {
		return "", "", errors.New("empty profile identifier")
	}
	index := strings.IndexByte(compact, '-')
	if index < 0 {
		return compact, "", nil
	}
	clone := compact[index:]
	if !validClonePath(clone) {
		return "", "", fmt.Errorf("clone path %q must look like -1 or -1-7", clone)
	}
	return compact[:index], clone, nil
}

// validClonePath accepts "" or one or more dash-prefixed numeric segments.
func validClonePath(clone string) bool {
	rest := clone
	for len(rest) > 0 {
		if rest[0] != '-' {
			return false
		}
		rest = rest[1:]
		digits := 0
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		if digits == 0 {
			return false
		}
		rest = rest[digits:]
	}
	return true
}

// ParseAccountID normalises a profile name into its account number.
func ParseAccountID(raw string) (AccountID, error) {
	base, _, err := SplitClone(raw)
	if err != nil {
		return "", err
	}
	if len(base) != 16 {
		return "", fmt.Errorf("account %q must be 16 digits, got %d", raw, len(base))
	}
	for _, digit := range base {
		if digit < '0' || digit > '9' {
			return "", fmt.Errorf("account %q contains a non-digit", raw)
		}
	}
	return AccountID(base), nil
}

// Validate checks the invariants a slot must satisfy before it is stored.
func (s Slot) Validate() error {
	if s.ID == "" {
		return errors.New("slot id is empty")
	}
	if s.Account == "" {
		return errors.New("slot account is empty")
	}
	if len(s.Account) != 16 {
		return fmt.Errorf("account %q must be 16 digits", s.Account)
	}
	if s.Done && s.DoneAt == nil {
		return errors.New("slot is done but has no done timestamp")
	}
	if !s.Done && s.DoneAt != nil {
		return errors.New("slot is not done but has a done timestamp")
	}
	return nil
}

// Mark records the operator's "processed" mark.
//
// Marking is allowed on held and missing slots: hold only excludes the slot from
// automation, and a missing instance may have been processed before it vanished.
func (s *Slot) Mark(at time.Time) {
	stamp := at.UTC()
	s.Done = true
	s.DoneAt = &stamp
}

// Unmark clears the mark.
func (s *Slot) Unmark() {
	s.Done = false
	s.DoneAt = nil
}

// Runnable reports whether automation may work on this slot.
//
// A held slot is an operator decision, a missing one has no instance, and a done
// one has already been processed: in all three cases the lease manager must
// refuse rather than guess.
func (s Slot) Runnable() bool {
	return !s.Hold && !s.Missing && !s.Done
}

// Names is the registry of full names ever issued.
//
// The rule from the legacy panel is absolute: a full name is never reused, not
// even after a slot is removed, because the name is the human identity an account
// is operated under. Keeping the registry in the domain (not in a UI) is what
// makes that rule survive any client.
type Names struct {
	issued map[string]struct{}
}

// NewNames creates an empty registry.
func NewNames() *Names {
	return &Names{issued: make(map[string]struct{})}
}

// Reserve claims name; false means it was already issued.
func (n *Names) Reserve(name string) bool {
	key := normaliseName(name)
	if key == "" {
		return false
	}
	if _, exists := n.issued[key]; exists {
		return false
	}
	n.issued[key] = struct{}{}
	return true
}

// Contains reports whether name was ever issued.
func (n *Names) Contains(name string) bool {
	_, exists := n.issued[normaliseName(name)]
	return exists
}

// Len is the number of issued names.
func (n *Names) Len() int {
	return len(n.issued)
}

// normaliseName makes uniqueness case- and whitespace-insensitive, so
// "Павлов  Михаил" and "павлов михаил" cannot both be issued.
func normaliseName(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}
