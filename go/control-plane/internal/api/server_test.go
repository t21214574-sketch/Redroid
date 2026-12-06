package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"redroid-farm/control-plane/internal/domain"
	"redroid-farm/control-plane/internal/lease"
	"redroid-farm/control-plane/internal/store"
)

type harness struct {
	server *Server
	store  *store.Memory
	leases *lease.Manager
	now    time.Time
	router http.Handler
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	memory := store.NewMemory()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	manager := lease.New(time.Minute, clock)

	for _, slot := range []domain.Slot{
		{ID: "a", Account: "2203830292260586", FullName: "Павлов Михаил Михайлович", CreatedAt: now},
		{ID: "b", Account: "2203830229798203", Clone: "-1", FullName: "Быков Кирилл Кириллович", CreatedAt: now},
	} {
		if err := memory.UpsertSlot(t.Context(), slot); err != nil {
			t.Fatalf("seed slot: %v", err)
		}
	}

	server := New(memory, manager, clock)
	return &harness{server: server, store: memory, leases: manager, now: now, router: server.Handler()}
}

func (h *harness) do(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, path, reader)
	recorder := httptest.NewRecorder()
	h.router.ServeHTTP(recorder, request)
	return recorder
}

func decode[T any](t *testing.T, recorder *httptest.ResponseRecorder) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(recorder.Body.Bytes(), &value); err != nil {
		t.Fatalf("decode %q: %v", recorder.Body.String(), err)
	}
	return value
}

func TestListSlotsAndFilters(t *testing.T) {
	h := newHarness(t)

	all := decode[struct {
		Slots []slotDTO `json:"slots"`
		Total int       `json:"total"`
	}](t, h.do(t, http.MethodGet, "/slots", ""))
	if all.Total != 2 {
		t.Fatalf("total = %d, want 2", all.Total)
	}

	if _, err := h.store.Slot(t.Context(), "a"); err != nil {
		t.Fatalf("slot a: %v", err)
	}
	slot, _ := h.store.Slot(t.Context(), "a")
	slot.Mark(h.now)
	if err := h.store.UpsertSlot(t.Context(), slot); err != nil {
		t.Fatalf("mark: %v", err)
	}

	todo := decode[struct {
		Slots []slotDTO `json:"slots"`
	}](t, h.do(t, http.MethodGet, "/slots?filter=todo", ""))
	if len(todo.Slots) != 1 || todo.Slots[0].ID != "b" {
		t.Fatalf("todo = %+v, want only b", todo.Slots)
	}

	done := decode[struct {
		Slots []slotDTO `json:"slots"`
	}](t, h.do(t, http.MethodGet, "/slots?filter=done", ""))
	if len(done.Slots) != 1 || done.Slots[0].ID != "a" {
		t.Fatalf("done = %+v, want only a", done.Slots)
	}

	if recorder := h.do(t, http.MethodGet, "/slots?filter=weird", ""); recorder.Code != http.StatusBadRequest {
		t.Fatalf("bad filter: status = %d, want 400", recorder.Code)
	}
}

func TestMarkUnmarkAndHold(t *testing.T) {
	h := newHarness(t)

	marked := decode[slotDTO](t, h.do(t, http.MethodPost, "/slots/a/mark", ""))
	if !marked.Done || marked.DoneAt == nil {
		t.Fatalf("marked = %+v", marked)
	}
	if want := h.now.Format(time.RFC3339); *marked.DoneAt != want {
		t.Fatalf("doneAt = %s, want %s", *marked.DoneAt, want)
	}

	unmarked := decode[slotDTO](t, h.do(t, http.MethodPost, "/slots/a/unmark", ""))
	if unmarked.Done || unmarked.DoneAt != nil {
		t.Fatalf("unmarked = %+v", unmarked)
	}

	held := decode[slotDTO](t, h.do(t, http.MethodPost, "/slots/a/hold", ""))
	if !held.Hold || held.Runnable {
		t.Fatalf("held = %+v", held)
	}

	released := decode[slotDTO](t, h.do(t, http.MethodPost, "/slots/a/hold", `{"hold":false}`))
	if released.Hold {
		t.Fatalf("released = %+v", released)
	}

	if recorder := h.do(t, http.MethodPost, "/slots/nope/mark", ""); recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown slot: status = %d, want 404", recorder.Code)
	}
}

func TestLeaseIsExclusivePerAccount(t *testing.T) {
	h := newHarness(t)

	first := h.do(t, http.MethodPost, "/leases", `{"slotId":"a","principal":"operator-1"}`)
	if first.Code != http.StatusCreated {
		t.Fatalf("first lease: %d %s", first.Code, first.Body.String())
	}
	leaseOne := decode[leaseDTO](t, first)
	if leaseOne.Account != "2203830292260586" || leaseOne.Principal != "operator-1" {
		t.Fatalf("lease = %+v", leaseOne)
	}

	// Same account through a clone must be refused.
	clone, _ := h.store.Slot(t.Context(), "b")
	clone.Account = "2203830292260586"
	if err := h.store.UpsertSlot(t.Context(), clone); err != nil {
		t.Fatalf("rewrite clone: %v", err)
	}
	conflict := h.do(t, http.MethodPost, "/leases", `{"slotId":"b"}`)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("clone lease: %d %s", conflict.Code, conflict.Body.String())
	}

	release := h.do(t, http.MethodDelete, "/leases/2203830292260586", "")
	if release.Code != http.StatusNoContent {
		t.Fatalf("release: %d %s", release.Code, release.Body.String())
	}
	if again := h.do(t, http.MethodDelete, "/leases/2203830292260586", ""); again.Code != http.StatusNotFound {
		t.Fatalf("second release: %d, want 404", again.Code)
	}

	if retry := h.do(t, http.MethodPost, "/leases", `{"slotId":"b"}`); retry.Code != http.StatusCreated {
		t.Fatalf("after release: %d %s", retry.Code, retry.Body.String())
	}
}

func TestLeaseRefusesNonRunnableSlots(t *testing.T) {
	h := newHarness(t)

	if code := h.do(t, http.MethodPost, "/slots/a/hold", "").Code; code != http.StatusOK {
		t.Fatalf("hold: %d", code)
	}
	recorder := h.do(t, http.MethodPost, "/leases", `{"slotId":"a"}`)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("held slot: %d %s", recorder.Code, recorder.Body.String())
	}
	if body := decode[map[string]string](t, recorder); !strings.Contains(body["error"], "hold") {
		t.Fatalf("error should mention hold: %q", body["error"])
	}
}

func TestPanelIsMountedWithoutShadowingTheApi(t *testing.T) {
	h := newHarness(t)

	panel := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = writer.Write([]byte("<html><body>panel:" + request.URL.Path + "</body></html>"))
	})
	router := New(h.store, h.leases, func() time.Time { return h.now }).WithPanel(panel).Handler()

	root := httptest.NewRecorder()
	router.ServeHTTP(root, httptest.NewRequest(http.MethodGet, "/", nil))
	if root.Code != http.StatusOK || !strings.Contains(root.Body.String(), "<html>") {
		t.Fatalf("panel at /: %d %q", root.Code, root.Body.String())
	}

	// A client-side route falls through to the panel…
	spa := httptest.NewRecorder()
	router.ServeHTTP(spa, httptest.NewRequest(http.MethodGet, "/slots/room-7", nil))
	if spa.Code != http.StatusOK || !strings.Contains(spa.Body.String(), "panel:/slots/room-7") {
		t.Fatalf("spa route: %d %q", spa.Code, spa.Body.String())
	}

	// …while the API keeps its own patterns.
	api := httptest.NewRecorder()
	router.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/slots?filter=all", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), "\"slots\"") {
		t.Fatalf("api route: %d %q", api.Code, api.Body.String())
	}
}

func TestLeaseValidationAndHealth(t *testing.T) {
	h := newHarness(t)

	if code := h.do(t, http.MethodPost, "/leases", `{}`).Code; code != http.StatusBadRequest {
		t.Fatalf("missing slotId: %d, want 400", code)
	}
	if code := h.do(t, http.MethodPost, "/leases", `{"slotId":"nope"}`).Code; code != http.StatusNotFound {
		t.Fatalf("unknown slot: %d, want 404", code)
	}

	health := decode[map[string]string](t, h.do(t, http.MethodGet, "/healthz", ""))
	if health["status"] != "ok" {
		t.Fatalf("health = %+v", health)
	}
}
