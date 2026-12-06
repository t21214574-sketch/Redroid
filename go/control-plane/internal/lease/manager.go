// Package lease hands out exclusive rights to work on an account.
//
// The unit of exclusivity is the *account*, not the slot: upstream one account is
// cloned into many profiles, and running two clones of the same account at the
// same time is exactly the pattern that anti-fraud systems flag. Leases therefore
// lock the whole account group, while different accounts proceed in parallel.
package lease

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"redroid-farm/control-plane/internal/domain"
)

// ErrSlotHeld is returned by TryAcquire when the account is already leased.
var ErrSlotHeld = errors.New("account is already leased")

// pollInterval is how often a blocked Acquire re-checks the account.
//
// Polling instead of a condition variable keeps cancellation simple: the waiter
// selects on the context, so a client disconnect frees the queue position
// immediately. Admission happens once per operator action, so a few milliseconds
// of granularity is invisible.
const pollInterval = 5 * time.Millisecond

// Request asks for the right to work on one slot.
type Request struct {
	// Slot the caller wants.
	Slot domain.SlotID
	// Account the slot belongs to; the lease locks all of its clones.
	Account domain.AccountID
	// Principal is the operator or agent identity, for audit.
	Principal string
}

// Lease is an exclusive right to work on an account.
type Lease struct {
	// ID is unique per acquisition, for audit and logs.
	ID string
	// Slot that was requested.
	Slot domain.SlotID
	// Account locked by this lease.
	Account domain.AccountID
	// Principal that holds it.
	Principal string
	// AcquiredAt is when the lease started.
	AcquiredAt time.Time
	// Deadline after which the lease may be reclaimed.
	Deadline time.Time

	manager *Manager
	once    sync.Once
}

// Release returns the account to the pool. It is idempotent.
func (l *Lease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.manager.release(l)
	})
}

// Expired reports whether the deadline has passed at the manager's clock.
func (l *Lease) Expired() bool {
	return !l.manager.now().Before(l.Deadline)
}

// Manager is the lease table.
type Manager struct {
	mu     sync.Mutex
	leases map[domain.AccountID]*Lease
	ttl    time.Duration
	now    func() time.Time
	nextID uint64
}

// New creates a manager with a lease TTL and an injectable clock.
//
// The clock is explicit so tests can expire leases without sleeping, and so a
// future control plane can run on a monotonic source of its own.
func New(ttl time.Duration, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{
		leases: make(map[domain.AccountID]*Lease),
		ttl:    ttl,
		now:    now,
	}
}

// Acquire blocks until the account is free, the context is done, or an existing
// lease expires.
//
// A held slot is *not* checked here: hold is a queue decision, and the caller
// owns the policy. The manager only guarantees exclusivity.
func (m *Manager) Acquire(ctx context.Context, request Request) (*Lease, error) {
	if request.Account == "" {
		return nil, errors.New("lease request without an account")
	}
	for {
		if lease, ok := m.tryTake(request); ok {
			return lease, nil
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("acquire %s: %w", request.Account, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

// TryAcquire takes the lease without blocking, or reports ErrSlotHeld.
func (m *Manager) TryAcquire(request Request) (*Lease, error) {
	if request.Account == "" {
		return nil, errors.New("lease request without an account")
	}
	if lease, ok := m.tryTake(request); ok {
		return lease, nil
	}
	return nil, ErrSlotHeld
}

// Snapshot is a copy of a lease's public fields, safe to hand out.
//
// The live *Lease carries a sync.Once and a back-pointer to the manager, so
// returning it by value would copy a lock and let a caller outlive its lease.
type Snapshot struct {
	// ID of the lease.
	ID string
	// Slot that was requested.
	Slot domain.SlotID
	// Account locked by the lease.
	Account domain.AccountID
	// Principal that holds it.
	Principal string
	// AcquiredAt is when the lease started.
	AcquiredAt time.Time
	// Deadline after which the lease may be reclaimed.
	Deadline time.Time
}

// Holder reports the current lease for an account, if any.
func (m *Manager) Holder(account domain.AccountID) (Snapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lease, ok := m.leases[account]
	if !ok || m.expiredLocked(lease) {
		return Snapshot{}, false
	}
	return Snapshot{
		ID:         lease.ID,
		Slot:       lease.Slot,
		Account:    lease.Account,
		Principal:  lease.Principal,
		AcquiredAt: lease.AcquiredAt,
		Deadline:   lease.Deadline,
	}, true
}

// Active reports the number of live leases.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	live := 0
	for _, lease := range m.leases {
		if !m.expiredLocked(lease) {
			live++
		}
	}
	return live
}

func (m *Manager) tryTake(request Request) (*Lease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.leases[request.Account]; ok {
		if !m.expiredLocked(existing) {
			return nil, false
		}
		// An expired lease is reclaimable: the holder is gone or stuck, and the
		// farm must not wedge on its behalf.
		delete(m.leases, request.Account)
	}

	m.nextID++
	now := m.now()
	lease := &Lease{
		ID:         fmt.Sprintf("lease-%d", m.nextID),
		Slot:       request.Slot,
		Account:    request.Account,
		Principal:  request.Principal,
		AcquiredAt: now,
		Deadline:   now.Add(m.ttl),
		manager:    m,
	}
	m.leases[request.Account] = lease
	return lease, true
}

// ReleaseAccount drops the lease on an account, whoever holds it.
//
// This is the operator-side escape hatch behind `DELETE /leases/{account}`: the
// holder may be a crashed agent that will never call Release, and waiting for the
// TTL is not always acceptable. Returns false when nothing was held.
func (m *Manager) ReleaseAccount(account domain.AccountID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	lease, ok := m.leases[account]
	if !ok || m.expiredLocked(lease) {
		delete(m.leases, account)
		return false
	}
	delete(m.leases, account)
	return true
}

func (m *Manager) release(lease *Lease) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if current, ok := m.leases[lease.Account]; ok && current == lease {
		delete(m.leases, lease.Account)
	}
}

func (m *Manager) expiredLocked(lease *Lease) bool {
	return !m.now().Before(lease.Deadline)
}
