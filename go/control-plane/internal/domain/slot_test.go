package domain

import (
	"testing"
	"time"
)

func TestParseAccountIDSplitsClones(t *testing.T) {
	cases := []struct {
		raw     string
		account string
		clone   string
	}{
		{"2203 8302 9226 0586", "2203830292260586", ""},
		{"2203830291281328", "2203830291281328", ""},
		{"2203 8302 2979 8203-1", "2203830229798203", "-1"},
		{"2203 8302 2979 8203-1-7-5", "2203830229798203", "-1-7-5"},
	}

	for _, testCase := range cases {
		account, err := ParseAccountID(testCase.raw)
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", testCase.raw, err)
		}
		if string(account) != testCase.account {
			t.Errorf("%q: account = %q, want %q", testCase.raw, account, testCase.account)
		}
		_, clone, err := SplitClone(testCase.raw)
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", testCase.raw, err)
		}
		if clone != testCase.clone {
			t.Errorf("%q: clone = %q, want %q", testCase.raw, clone, testCase.clone)
		}
	}
}

func TestParseAccountIDRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"", "   ", "123", "220383029226058X", "2203 8302 9226 0586-"} {
		if _, err := ParseAccountID(raw); err == nil {
			t.Errorf("%q: expected an error", raw)
		}
	}
}

func TestSlotValidationMatchesMarkState(t *testing.T) {
	stamp := time.Unix(1_700_000_000, 0)

	slot := Slot{ID: "x", Account: "2203830292260586", FullName: "Павлов Михаил Михайлович"}
	if err := slot.Validate(); err != nil {
		t.Fatalf("clean slot must validate: %v", err)
	}

	slot.Mark(stamp)
	if err := slot.Validate(); err != nil {
		t.Fatalf("marked slot must validate: %v", err)
	}
	if !slot.Done || slot.DoneAt == nil || !slot.DoneAt.Equal(stamp) {
		t.Fatalf("mark did not stick: %+v", slot)
	}

	slot.Unmark()
	if err := slot.Validate(); err != nil {
		t.Fatalf("unmarked slot must validate: %v", err)
	}

	broken := slot
	broken.Done = true
	if err := broken.Validate(); err == nil {
		t.Fatal("done without a timestamp must be rejected")
	}
}

func TestRunnableExcludesHoldMissingAndDone(t *testing.T) {
	base := Slot{ID: "x", Account: "2203830292260586"}
	if !base.Runnable() {
		t.Fatal("a clean slot must be runnable")
	}

	held := base
	held.Hold = true
	if held.Runnable() {
		t.Fatal("a held slot must not be runnable")
	}

	missing := base
	missing.Missing = true
	if missing.Runnable() {
		t.Fatal("a missing slot must not be runnable")
	}

	done := base
	done.Mark(time.Now())
	if done.Runnable() {
		t.Fatal("a done slot must not be runnable")
	}
}

func TestNamesNeverReissue(t *testing.T) {
	names := NewNames()

	if !names.Reserve("Павлов Михаил Михайлович") {
		t.Fatal("first reservation must succeed")
	}
	if names.Reserve("Павлов Михаил Михайлович") {
		t.Fatal("the same name must not be issued twice")
	}
	// Case and spacing are normalised: the same human name must not slip through.
	if names.Reserve("павлов   михаил михайлович") {
		t.Fatal("normalised duplicate must not be issued")
	}
	if names.Reserve("") {
		t.Fatal("empty name must not be issued")
	}
	if !names.Contains("Павлов Михаил Михайлович") {
		t.Fatal("issued name must be found")
	}
	if got := names.Len(); got != 1 {
		t.Fatalf("registry size = %d, want 1", got)
	}
}
