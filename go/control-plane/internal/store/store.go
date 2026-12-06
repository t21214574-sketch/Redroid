// Package store persists the operator queue.
//
// The interface is deliberately small and transaction-friendly: the SQLite
// implementation (next increment) must be able to satisfy it without the API layer
// growing database-shaped methods, and the in-memory implementation keeps the
// domain testable without a filesystem.
package store

import (
	"context"
	"errors"

	"redroid-farm/control-plane/internal/domain"
)

// ErrNotFound is returned by Slot when the id is unknown.
var ErrNotFound = errors.New("slot not found")

// Store is the queue's persistence boundary.
type Store interface {
	// Slots returns every slot, ordered by creation time then id.
	Slots(ctx context.Context) ([]domain.Slot, error)

	// Slot returns one slot; ErrNotFound when it is unknown.
	Slot(ctx context.Context, id domain.SlotID) (domain.Slot, error)

	// UpsertSlot inserts or replaces a slot, keeping its id.
	UpsertSlot(ctx context.Context, slot domain.Slot) error

	// ReserveName claims a full name for the history of the farm.
	//
	// Returns false when the name was already issued; implementations must make
	// this check-and-insert atomic, because two imports racing on the same name
	// would otherwise both succeed.
	ReserveName(ctx context.Context, name string) (bool, error)

	// IssuedNames returns every name ever issued, for diagnostics and export.
	IssuedNames(ctx context.Context) ([]string, error)
}
