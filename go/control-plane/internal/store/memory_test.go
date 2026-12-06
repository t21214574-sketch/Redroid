package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"redroid-farm/control-plane/internal/domain"
)

func sampleSlot(id domain.SlotID, account domain.AccountID, created time.Time) domain.Slot {
	return domain.Slot{
		ID:        id,
		Account:   account,
		FullName:  "Павлов Михаил Михайлович",
		CreatedAt: created,
	}
}

func TestMemoryUpsertAndRead(t *testing.T) {
	ctx := context.Background()
	memory := NewMemory()

	slot := sampleSlot("a", "2203830292260586", time.Unix(1_700_000_000, 0))
	if err := memory.UpsertSlot(ctx, slot); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	loaded, err := memory.Slot(ctx, "a")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if loaded.FullName != slot.FullName || loaded.Account != slot.Account {
		t.Fatalf("loaded = %+v", loaded)
	}

	if _, err := memory.Slot(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing slot: got %v, want ErrNotFound", err)
	}
}

func TestMemoryRejectsInvalidSlots(t *testing.T) {
	ctx := context.Background()
	memory := NewMemory()

	invalid := domain.Slot{ID: "x", Account: "2203830292260586", Done: true}
	if err := memory.UpsertSlot(ctx, invalid); err == nil {
		t.Fatal("done slot without a timestamp must be rejected")
	}
}

func TestMemoryOrdersByCreationThenID(t *testing.T) {
	ctx := context.Background()
	memory := NewMemory()

	base := time.Unix(1_700_000_000, 0)
	for _, slot := range []domain.Slot{
		sampleSlot("c", "2203830292260586", base.Add(2*time.Second)),
		sampleSlot("b", "2203830292260587", base),
		sampleSlot("a", "2203830292260588", base),
	} {
		if err := memory.UpsertSlot(ctx, slot); err != nil {
			t.Fatalf("upsert %s: %v", slot.ID, err)
		}
	}

	slots, err := memory.Slots(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	got := []domain.SlotID{slots[0].ID, slots[1].ID, slots[2].ID}
	want := []domain.SlotID{"a", "b", "c"}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

func TestMemoryNameReservationIsCaseInsensitive(t *testing.T) {
	ctx := context.Background()
	memory := NewMemory()

	first, err := memory.ReserveName(ctx, "Павлов Михаил Михайлович")
	if err != nil || !first {
		t.Fatalf("first reservation: %v %v", first, err)
	}

	second, err := memory.ReserveName(ctx, "павлов   михаил михайлович")
	if err != nil {
		t.Fatalf("second reservation: %v", err)
	}
	if second {
		t.Fatal("normalised duplicate must not be reserved")
	}

	empty, err := memory.ReserveName(ctx, "   ")
	if err != nil || empty {
		t.Fatalf("empty name: %v %v", empty, err)
	}

	names, err := memory.IssuedNames(ctx)
	if err != nil {
		t.Fatalf("issued names: %v", err)
	}
	if len(names) != 1 {
		t.Fatalf("issued names = %v, want one entry", names)
	}
}
