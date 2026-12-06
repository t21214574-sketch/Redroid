package lease

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"redroid-farm/control-plane/internal/domain"
)

const (
	accountOne domain.AccountID = "2203830229798203"
	accountTwo domain.AccountID = "2203830292260586"
)

func TestCloneOfTheSameAccountIsExclusive(t *testing.T) {
	manager := New(time.Minute, nil)

	first, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne, Principal: "operator-1"})
	if err != nil {
		t.Fatalf("first lease: %v", err)
	}

	// A different slot, same account: this is the clone case that must not run in
	// parallel with its sibling.
	if _, err := manager.TryAcquire(Request{Slot: "b", Account: accountOne}); !errors.Is(err, ErrSlotHeld) {
		t.Fatalf("clone lease: got %v, want ErrSlotHeld", err)
	}

	// A different account is not blocked at all.
	if _, err := manager.TryAcquire(Request{Slot: "c", Account: accountTwo}); err != nil {
		t.Fatalf("other account must be leaseable: %v", err)
	}

	first.Release()
	second, err := manager.TryAcquire(Request{Slot: "b", Account: accountOne})
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	if second.ID == first.ID {
		t.Fatal("a new acquisition must get a new lease id")
	}
}

func TestAcquireWaitsForRelease(t *testing.T) {
	manager := New(time.Minute, nil)
	held, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne})
	if err != nil {
		t.Fatalf("hold: %v", err)
	}

	acquired := make(chan *Lease, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		lease, err := manager.Acquire(ctx, Request{Slot: "b", Account: accountOne})
		if err == nil {
			acquired <- lease
		}
	}()

	select {
	case <-acquired:
		t.Fatal("acquired while the account was still leased")
	case <-time.After(30 * time.Millisecond):
	}

	held.Release()

	select {
	case lease := <-acquired:
		lease.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("waiter was not woken by the release")
	}
	if got := manager.Active(); got != 0 {
		t.Fatalf("active leases = %d, want 0", got)
	}
}

func TestAcquireHonoursContextDeadline(t *testing.T) {
	manager := New(time.Minute, nil)
	held, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne})
	if err != nil {
		t.Fatalf("hold: %v", err)
	}
	defer held.Release()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	_, err = manager.Acquire(ctx, Request{Slot: "b", Account: accountOne})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want context.DeadlineExceeded", err)
	}
}

func TestExpiredLeaseIsReclaimable(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	manager := New(time.Minute, clock)

	first, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne})
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if !first.Deadline.Equal(now.Add(time.Minute)) {
		t.Fatalf("deadline = %v, want now+1m", first.Deadline)
	}

	// Still inside the TTL: the account stays locked.
	now = now.Add(30 * time.Second)
	if _, err := manager.TryAcquire(Request{Slot: "b", Account: accountOne}); !errors.Is(err, ErrSlotHeld) {
		t.Fatalf("inside TTL: got %v, want ErrSlotHeld", err)
	}

	// Past the TTL: the stuck holder must not wedge the account.
	now = now.Add(31 * time.Second)
	second, err := manager.TryAcquire(Request{Slot: "b", Account: accountOne})
	if err != nil {
		t.Fatalf("after TTL: %v", err)
	}

	// Late release from the evicted holder must not free the new lease.
	first.Release()
	if _, ok := manager.Holder(accountOne); !ok {
		t.Fatal("stale release removed the current lease")
	}
	second.Release()
}

func TestReleaseIsIdempotent(t *testing.T) {
	manager := New(time.Minute, nil)
	lease, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	lease.Release()
	lease.Release()

	if got := manager.Active(); got != 0 {
		t.Fatalf("active = %d, want 0", got)
	}
	if _, ok := manager.Holder(accountOne); ok {
		t.Fatal("holder must be gone after release")
	}
}

func TestHolderReportsTheLiveLease(t *testing.T) {
	manager := New(time.Minute, nil)
	lease, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne, Principal: "operator-7"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer lease.Release()

	holder, ok := manager.Holder(accountOne)
	if !ok {
		t.Fatal("expected a live holder")
	}
	if holder.Principal != "operator-7" || holder.Slot != "a" {
		t.Fatalf("holder = %+v", holder)
	}
	if _, ok := manager.Holder(accountTwo); ok {
		t.Fatal("unrelated account must not be reported as held")
	}
}

func TestRequestWithoutAccountIsRejected(t *testing.T) {
	manager := New(time.Minute, nil)
	if _, err := manager.TryAcquire(Request{Slot: "a"}); err == nil {
		t.Fatal("expected an error for a request without an account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := manager.Acquire(ctx, Request{Slot: "a"}); err == nil {
		t.Fatal("expected an error for a request without an account")
	}
}

func TestReleaseAccountFreesAnAbandonedLease(t *testing.T) {
	manager := New(time.Minute, nil)
	held, err := manager.TryAcquire(Request{Slot: "a", Account: accountOne, Principal: "crashed-agent"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	if !manager.ReleaseAccount(accountOne) {
		t.Fatal("operator release must report that it freed a lease")
	}
	if manager.ReleaseAccount(accountOne) {
		t.Fatal("second release must report nothing to free")
	}
	if _, ok := manager.Holder(accountOne); ok {
		t.Fatal("account must be free after the operator release")
	}

	// The evicted holder's own Release must not break the next acquisition.
	held.Release()
	next, err := manager.TryAcquire(Request{Slot: "b", Account: accountOne})
	if err != nil {
		t.Fatalf("after operator release: %v", err)
	}
	held.Release()
	if _, ok := manager.Holder(accountOne); !ok {
		t.Fatal("stale release removed the current lease")
	}
	next.Release()
}

func TestConcurrentAcquireReleaseLeavesNothingBehind(t *testing.T) {
	manager := New(time.Minute, nil)

	const workers = 16
	var waitGroup sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		waitGroup.Add(1)
		go func(index int) {
			defer waitGroup.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			acquired, err := manager.Acquire(ctx, Request{
				Slot:      domain.SlotID(fmt.Sprintf("slot-%d", index)),
				Account:   accountOne,
				Principal: "operator",
			})
			if err != nil {
				t.Errorf("worker %d: %v", index, err)
				return
			}
			acquired.Release()
		}(worker)
	}
	waitGroup.Wait()

	if got := manager.Active(); got != 0 {
		t.Fatalf("active = %d, want 0", got)
	}
}
