package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"redroid-farm/control-plane/internal/domain"
)

func openTestSQLite(t *testing.T) *SQLite {
	t.Helper()
	path := filepath.Join(t.TempDir(), "queue.db")
	database, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestSQLiteRoundTripsSlots(t *testing.T) {
	ctx := context.Background()
	database := openTestSQLite(t)

	stamp := time.Unix(1_700_000_000, 0)
	slot := domain.Slot{
		ID:        "2203830292260586-1",
		Account:   "2203830292260586",
		Clone:     "-1",
		FullName:  "Павлов Михаил Михайлович",
		CreatedAt: stamp,
		Hold:      true,
		Link:      "https://example.invalid/task/1",
		Missing:   true,
	}
	slot.Mark(stamp.Add(time.Hour))

	if err := database.UpsertSlot(ctx, slot); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	loaded, err := database.Slot(ctx, slot.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if loaded.Account != slot.Account || loaded.Clone != "-1" || loaded.FullName != slot.FullName {
		t.Fatalf("loaded = %+v", loaded)
	}
	if !loaded.Hold || !loaded.Missing || !loaded.Done || loaded.DoneAt == nil {
		t.Fatalf("flags lost: %+v", loaded)
	}
	if !loaded.DoneAt.Equal(stamp.Add(time.Hour)) {
		t.Fatalf("doneAt = %v", loaded.DoneAt)
	}
	if !loaded.CreatedAt.Equal(stamp) {
		t.Fatalf("createdAt = %v", loaded.CreatedAt)
	}
}

func TestSQLiteSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "queue.db")

	first, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	slot := domain.Slot{ID: "a", Account: "2203830292260586", FullName: "Иванов Иван Иванович", CreatedAt: time.Unix(1, 0)}
	if err := first.UpsertSlot(ctx, slot); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if reserved, err := first.ReserveName(ctx, slot.FullName); err != nil || !reserved {
		t.Fatalf("reserve: %v %v", reserved, err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	second, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = second.Close() }()

	if _, err := second.Slot(ctx, "a"); err != nil {
		t.Fatalf("slot after reopen: %v", err)
	}
	// The name registry must survive too, otherwise a restart could reissue a name.
	if reserved, err := second.ReserveName(ctx, slot.FullName); err != nil || reserved {
		t.Fatalf("name must stay reserved after reopen: %v %v", reserved, err)
	}
}

func TestSQLiteOrdersAndFiltersNames(t *testing.T) {
	ctx := context.Background()
	database := openTestSQLite(t)

	base := time.Unix(1_700_000_000, 0)
	for _, slot := range []domain.Slot{
		{ID: "c", Account: "2203830292260586", CreatedAt: base.Add(2 * time.Second)},
		{ID: "a", Account: "2203830292260587", CreatedAt: base},
		{ID: "b", Account: "2203830292260588", CreatedAt: base},
	} {
		if err := database.UpsertSlot(ctx, slot); err != nil {
			t.Fatalf("upsert %s: %v", slot.ID, err)
		}
	}

	slots, err := database.Slots(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	want := []domain.SlotID{"a", "b", "c"}
	for index, expected := range want {
		if slots[index].ID != expected {
			t.Fatalf("slot %d = %s, want %s", index, slots[index].ID, expected)
		}
	}

	// Duplicate reservation, including a case variant, must be refused.
	if reserved, err := database.ReserveName(ctx, "Павлов Михаил"); err != nil || !reserved {
		t.Fatalf("first reserve: %v %v", reserved, err)
	}
	if reserved, err := database.ReserveName(ctx, "павлов   михаил"); err != nil || reserved {
		t.Fatalf("duplicate reserve: %v %v", reserved, err)
	}

	names, err := database.IssuedNames(ctx)
	if err != nil {
		t.Fatalf("names: %v", err)
	}
	if len(names) != 1 {
		t.Fatalf("names = %v", names)
	}
}

func TestSQLiteUpsertUpdatesInPlace(t *testing.T) {
	ctx := context.Background()
	database := openTestSQLite(t)

	slot := domain.Slot{ID: "a", Account: "2203830292260586", CreatedAt: time.Unix(1, 0)}
	if err := database.UpsertSlot(ctx, slot); err != nil {
		t.Fatalf("insert: %v", err)
	}
	slot.Mark(time.Unix(2, 0))
	slot.Hold = true
	if err := database.UpsertSlot(ctx, slot); err != nil {
		t.Fatalf("update: %v", err)
	}

	loaded, err := database.Slot(ctx, "a")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !loaded.Done || !loaded.Hold {
		t.Fatalf("update lost: %+v", loaded)
	}

	if _, err := database.Slot(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: got %v, want ErrNotFound", err)
	}
	if err := database.UpsertSlot(ctx, domain.Slot{ID: "x", Account: "2203830292260586", Done: true}); err == nil {
		t.Fatal("invalid slot must be rejected before it reaches SQL")
	}
}
