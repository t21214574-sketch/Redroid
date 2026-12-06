package legacy

import (
	"context"
	"strings"
	"testing"
	"time"

	"redroid-farm/control-plane/internal/store"
)

// fixture mirrors the real `mumu-data.json`: spaces in profile numbers, clone
// suffixes, a done row, a done row without a timestamp, a malformed profile and an
// `issued` list that repeats a name in different case.
const fixture = `{
  "version": 1,
  "rows": [
    {"idx": 0, "fio": "Павлов Михаил Михайлович", "hold": true, "profile": "2203 8302 9226 0586",
     "link": "https://example.invalid/task/1", "created": 1794423127, "done": true, "doneAt": "2026-11-29T17:08:13"},
    {"idx": 96, "fio": "Быков Кирилл Кириллович", "hold": false, "profile": "2203 8302 2979 8203-1-7",
     "link": "", "created": 1795370899, "done": false, "doneAt": ""},
    {"idx": 117, "fio": "Иванов Иван Иванович", "hold": false, "profile": "123",
     "link": "", "created": 1795370899, "done": false, "doneAt": ""},
    {"idx": 3, "fio": "Исаева Милана Александровна", "hold": false, "profile": "2203830291281328",
     "link": "", "created": 1794496284, "done": true, "doneAt": ""}
  ],
  "issued": ["Павлов Михаил Михайлович", "павлов михаил михайлович", "Исаева Милана Александровна"],
  "filter": "todo",
  "sort": "idx",
  "winX": 0, "winY": 0, "winW": 786, "winH": 1528
}`

func TestImportMapsRowsAndReportsSkips(t *testing.T) {
	ctx := context.Background()
	memory := store.NewMemory()

	report, err := Import(ctx, strings.NewReader(fixture), memory)
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if report.Rows != 4 {
		t.Fatalf("rows = %d, want 4", report.Rows)
	}
	if report.Imported != 3 {
		t.Fatalf("imported = %d, want 3", report.Imported)
	}
	if report.Skipped != 1 || len(report.Warnings) != 1 {
		t.Fatalf("skipped = %d, warnings = %v", report.Skipped, report.Warnings)
	}
	if !strings.Contains(report.Warnings[0], "123") {
		t.Fatalf("warning should name the bad profile: %q", report.Warnings[0])
	}

	// Original profile: hold, link and the done timestamp survive.
	original, err := memory.Slot(ctx, "2203830292260586")
	if err != nil {
		t.Fatalf("original slot: %v", err)
	}
	if !original.Hold || original.Link == "" || !original.Done || original.DoneAt == nil {
		t.Fatalf("original slot lost data: %+v", original)
	}
	if want := time.Date(2026, 11, 29, 17, 8, 13, 0, time.UTC); !original.DoneAt.Equal(want) {
		t.Fatalf("doneAt = %v, want %v", original.DoneAt, want)
	}

	// Clone: id derived from account + clone path, not done.
	clone, err := memory.Slot(ctx, "2203830229798203-1-7")
	if err != nil {
		t.Fatalf("clone slot: %v", err)
	}
	if clone.Account != "2203830229798203" || clone.Clone != "-1-7" || clone.Done {
		t.Fatalf("clone slot = %+v", clone)
	}

	// Done without a timestamp must not lose the mark.
	unstamped, err := memory.Slot(ctx, "2203830291281328")
	if err != nil {
		t.Fatalf("unstamped slot: %v", err)
	}
	if !unstamped.Done || unstamped.DoneAt == nil || !unstamped.DoneAt.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("unstamped slot = %+v", unstamped)
	}

	// Names: the case-insensitive duplicate in `issued` collapses to one.
	if report.Names != 3 {
		t.Fatalf("names = %d, want 3", report.Names)
	}
}

func TestImportIsIdempotentForSlots(t *testing.T) {
	ctx := context.Background()
	memory := store.NewMemory()

	if _, err := Import(ctx, strings.NewReader(fixture), memory); err != nil {
		t.Fatalf("first import: %v", err)
	}
	second, err := Import(ctx, strings.NewReader(fixture), memory)
	if err != nil {
		t.Fatalf("second import: %v", err)
	}

	if second.Imported != 3 {
		t.Fatalf("second import wrote %d slots, want 3", second.Imported)
	}
	slots, err := memory.Slots(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(slots) != 3 {
		t.Fatalf("slots = %d, want 3 (import must be idempotent)", len(slots))
	}
}

func TestImportRejectsBrokenJSON(t *testing.T) {
	ctx := context.Background()
	if _, err := Import(ctx, strings.NewReader("{not json"), store.NewMemory()); err == nil {
		t.Fatal("expected a decode error")
	}
}
