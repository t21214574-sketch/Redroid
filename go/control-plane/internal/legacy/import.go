// Package legacy imports the queue data produced by the MuMu panel.
//
// The importer is intentionally forgiving in one direction only: it accepts the
// shapes that actually exist on disk (rows with and without `hold`, timestamps with
// and without a zone, profile names with spaces and clone suffixes) and refuses
// nothing silently — every skipped row carries a warning, so an operator can see
// what did not make it across.
package legacy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"redroid-farm/control-plane/internal/domain"
	"redroid-farm/control-plane/internal/store"
)

// document is the on-disk shape of `mumu-data.json`.
//
// Unknown fields are ignored by `encoding/json`, which is what lets the same
// decoder read the older spec version (`missing`, nested `window`) and the current
// one (`hold`, `link`, flat `winX…`).
type document struct {
	Version int      `json:"version"`
	Rows    []row    `json:"rows"`
	Issued  []string `json:"issued"`
}

type row struct {
	Index   int    `json:"idx"`
	Fio     string `json:"fio"`
	Hold    bool   `json:"hold"`
	Profile string `json:"profile"`
	Link    string `json:"link"`
	Created int64  `json:"created"`
	Done    bool   `json:"done"`
	DoneAt  string `json:"doneAt"`
	Missing bool   `json:"missing"`
}

// Report describes what the import did.
type Report struct {
	// Rows is the number of rows in the file.
	Rows int
	// Imported is the number of slots written.
	Imported int
	// Skipped is the number of rows rejected by validation.
	Skipped int
	// Names is the number of full names in the registry afterwards.
	Names int
	// Warnings explains every skipped row.
	Warnings []string
}

// Import reads a legacy document and writes slots and names into target.
//
// Slots are keyed by account+clone, so importing the same file twice is
// idempotent apart from the name registry, which only ever grows — that is the
// intended behaviour, because a name once issued must never come back.
func Import(ctx context.Context, reader io.Reader, target store.Store) (Report, error) {
	var source document
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(&source); err != nil {
		return Report{}, fmt.Errorf("decode legacy document: %w", err)
	}

	report := Report{Rows: len(source.Rows)}

	// Names first: the registry must know every name before slots are written, and
	// the `issued` list may contain names of rows that were already removed.
	reserved := make(map[string]struct{})
	for _, name := range source.Issued {
		if _, seen := reserved[normalise(name)]; seen {
			continue
		}
		if _, err := target.ReserveName(ctx, name); err != nil {
			return report, fmt.Errorf("reserve issued name: %w", err)
		}
		reserved[normalise(name)] = struct{}{}
	}

	for _, entry := range source.Rows {
		slot, err := convert(entry)
		if err != nil {
			report.Skipped++
			report.Warnings = append(report.Warnings, fmt.Sprintf("idx %d: %v", entry.Index, err))
			continue
		}

		if _, err := target.ReserveName(ctx, slot.FullName); err != nil {
			return report, fmt.Errorf("reserve name for %s: %w", slot.ID, err)
		}
		if err := target.UpsertSlot(ctx, slot); err != nil {
			report.Skipped++
			report.Warnings = append(report.Warnings, fmt.Sprintf("idx %d: %v", entry.Index, err))
			continue
		}
		report.Imported++
	}

	names, err := target.IssuedNames(ctx)
	if err != nil {
		return report, fmt.Errorf("read issued names: %w", err)
	}
	report.Names = len(names)
	return report, nil
}

// convert maps one legacy row onto a slot.
func convert(entry row) (domain.Slot, error) {
	account, clone, err := domain.SplitClone(entry.Profile)
	if err != nil {
		return domain.Slot{}, err
	}
	accountID, err := domain.ParseAccountID(account)
	if err != nil {
		return domain.Slot{}, err
	}

	slot := domain.Slot{
		ID:       domain.NewSlotID(accountID, clone),
		Account:  accountID,
		Clone:    clone,
		FullName: entry.Fio,
		Hold:     entry.Hold,
		Link:     entry.Link,
		Missing:  entry.Missing,
	}

	if entry.Created > 0 {
		slot.CreatedAt = time.Unix(entry.Created, 0).UTC()
	}

	if entry.Done {
		doneAt, err := parseTimestamp(entry.DoneAt)
		if err != nil {
			return domain.Slot{}, fmt.Errorf("idx %d: %w", entry.Index, err)
		}
		slot.Mark(doneAt)
	}

	if err := slot.Validate(); err != nil {
		return domain.Slot{}, err
	}
	return slot, nil
}

// parseTimestamp accepts the panel's naive local timestamp and RFC 3339.
//
// A done row without a timestamp is normalised to the unix epoch: the mark matters
// more than the moment, and dropping the row would lose an operator's work.
func parseTimestamp(raw string) (time.Time, error) {
	if raw == "" {
		return time.Unix(0, 0).UTC(), nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unparsable doneAt %q", raw)
}

func normalise(name string) string {
	fields := make([]byte, 0, len(name))
	previousSpace := true
	for index := 0; index < len(name); index++ {
		character := name[index]
		if character == ' ' || character == '\t' {
			if !previousSpace {
				fields = append(fields, ' ')
				previousSpace = true
			}
			continue
		}
		if character >= 'A' && character <= 'Z' {
			character += 'a' - 'A'
		}
		fields = append(fields, character)
		previousSpace = false
	}
	for len(fields) > 0 && fields[len(fields)-1] == ' ' {
		fields = fields[:len(fields)-1]
	}
	return string(fields)
}
