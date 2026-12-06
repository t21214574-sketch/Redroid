package store

import (
	"context"
	"sort"
	"strings"
	"sync"

	"redroid-farm/control-plane/internal/domain"
)

// Memory is an in-memory Store.
//
// It exists for tests and for the first run of the API; it is not a fallback for
// production, because a restart would lose the queue.
type Memory struct {
	mutex sync.Mutex
	slots map[domain.SlotID]domain.Slot
	names map[string]struct{}
	order []domain.SlotID
}

// NewMemory creates an empty store.
func NewMemory() *Memory {
	return &Memory{
		slots: make(map[domain.SlotID]domain.Slot),
		names: make(map[string]struct{}),
	}
}

// Slots returns all slots ordered by creation time, then by id.
func (m *Memory) Slots(_ context.Context) ([]domain.Slot, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	slots := make([]domain.Slot, 0, len(m.slots))
	for _, slot := range m.slots {
		slots = append(slots, slot)
	}
	sort.SliceStable(slots, func(left, right int) bool {
		if slots[left].CreatedAt.Equal(slots[right].CreatedAt) {
			return slots[left].ID < slots[right].ID
		}
		return slots[left].CreatedAt.Before(slots[right].CreatedAt)
	})
	return slots, nil
}

// Slot returns one slot.
func (m *Memory) Slot(_ context.Context, id domain.SlotID) (domain.Slot, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	slot, ok := m.slots[id]
	if !ok {
		return domain.Slot{}, ErrNotFound
	}
	return slot, nil
}

// UpsertSlot inserts or replaces a slot.
func (m *Memory) UpsertSlot(_ context.Context, slot domain.Slot) error {
	if err := slot.Validate(); err != nil {
		return err
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, exists := m.slots[slot.ID]; !exists {
		m.order = append(m.order, slot.ID)
	}
	m.slots[slot.ID] = slot
	return nil
}

// ReserveName claims a name atomically.
func (m *Memory) ReserveName(_ context.Context, name string) (bool, error) {
	key := normalise(name)
	if key == "" {
		return false, nil
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, exists := m.names[key]; exists {
		return false, nil
	}
	m.names[key] = struct{}{}
	return true, nil
}

// IssuedNames returns every issued name, sorted.
func (m *Memory) IssuedNames(_ context.Context) ([]string, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	names := make([]string, 0, len(m.names))
	for name := range m.names {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// normalise mirrors domain name uniqueness: case- and whitespace-insensitive.
func normalise(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}
