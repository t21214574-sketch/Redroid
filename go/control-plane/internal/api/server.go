// Package api is the control plane's HTTP surface.
//
// API-first by design: the panel, the automation engine and any script talk to
// exactly these routes, so the panel can never grow behaviour the API does not
// have. Routes are plain `net/http` with method patterns — no framework, because
// the surface is a dozen endpoints and a router dependency would only add a
// version to track.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"redroid-farm/control-plane/internal/domain"
	"redroid-farm/control-plane/internal/lease"
	"redroid-farm/control-plane/internal/store"
)

// maxBodyBytes bounds request bodies; every payload here is a few hundred bytes.
const maxBodyBytes = 4 << 10

// Server wires the queue store and the lease manager into HTTP.
type Server struct {
	slots  store.Store
	leases *lease.Manager
	now    func() time.Time
	panel  http.Handler
}

// New creates a server. `now` is injectable so tests can pin timestamps.
func New(slots store.Store, leases *lease.Manager, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	return &Server{slots: slots, leases: leases, now: now}
}

// WithPanel mounts the built panel at `/`.
//
// API patterns are more specific than `/`, so they win without any prefix: the
// panel and the API share one origin and one binary.
func (s *Server) WithPanel(panel http.Handler) *Server {
	s.panel = panel
	return s
}

// Handler returns the router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /slots", s.listSlots)
	mux.HandleFunc("POST /slots/{id}/mark", s.markSlot)
	mux.HandleFunc("POST /slots/{id}/unmark", s.unmarkSlot)
	mux.HandleFunc("POST /slots/{id}/hold", s.holdSlot)
	mux.HandleFunc("POST /leases", s.acquireLease)
	mux.HandleFunc("DELETE /leases/{account}", s.releaseLease)
	if s.panel != nil {
		mux.Handle("/", s.panel)
	}
	return mux
}

// --- DTOs ------------------------------------------------------------------

type slotDTO struct {
	ID        string  `json:"id"`
	Account   string  `json:"account"`
	Clone     string  `json:"clone"`
	FullName  string  `json:"fullName"`
	CreatedAt string  `json:"createdAt"`
	Done      bool    `json:"done"`
	DoneAt    *string `json:"doneAt,omitempty"`
	Hold      bool    `json:"hold"`
	Link      string  `json:"link,omitempty"`
	Missing   bool    `json:"missing"`
	Runnable  bool    `json:"runnable"`
}

type leaseDTO struct {
	ID         string `json:"id"`
	Slot       string `json:"slot"`
	Account    string `json:"account"`
	Principal  string `json:"principal"`
	AcquiredAt string `json:"acquiredAt"`
	Deadline   string `json:"deadline"`
}

func toSlotDTO(slot domain.Slot) slotDTO {
	dto := slotDTO{
		ID:        string(slot.ID),
		Account:   string(slot.Account),
		Clone:     slot.Clone,
		FullName:  slot.FullName,
		CreatedAt: slot.CreatedAt.UTC().Format(time.RFC3339),
		Done:      slot.Done,
		Hold:      slot.Hold,
		Link:      slot.Link,
		Missing:   slot.Missing,
		Runnable:  slot.Runnable(),
	}
	if slot.DoneAt != nil {
		stamp := slot.DoneAt.UTC().Format(time.RFC3339)
		dto.DoneAt = &stamp
	}
	return dto
}

func toLeaseDTO(snapshot lease.Snapshot) leaseDTO {
	return leaseDTO{
		ID:         snapshot.ID,
		Slot:       string(snapshot.Slot),
		Account:    string(snapshot.Account),
		Principal:  snapshot.Principal,
		AcquiredAt: snapshot.AcquiredAt.UTC().Format(time.RFC3339),
		Deadline:   snapshot.Deadline.UTC().Format(time.RFC3339),
	}
}

// --- handlers --------------------------------------------------------------

func (s *Server) health(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) listSlots(writer http.ResponseWriter, request *http.Request) {
	slots, err := s.slots.Slots(request.Context())
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "cannot read slots")
		return
	}

	filter := request.URL.Query().Get("filter")
	selected := make([]slotDTO, 0, len(slots))
	for _, slot := range slots {
		switch filter {
		case "todo":
			if slot.Done {
				continue
			}
		case "done":
			if !slot.Done {
				continue
			}
		case "", "all":
		default:
			writeError(writer, http.StatusBadRequest, "filter must be all, todo or done")
			return
		}
		selected = append(selected, toSlotDTO(slot))
	}

	writeJSON(writer, http.StatusOK, map[string]any{
		"slots": selected,
		"total": len(selected),
	})
}

func (s *Server) markSlot(writer http.ResponseWriter, request *http.Request) {
	s.updateSlot(writer, request, func(slot *domain.Slot) {
		slot.Mark(s.now())
	})
}

func (s *Server) unmarkSlot(writer http.ResponseWriter, request *http.Request) {
	s.updateSlot(writer, request, func(slot *domain.Slot) {
		slot.Unmark()
	})
}

func (s *Server) holdSlot(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Hold *bool `json:"hold"`
	}
	if request.ContentLength > 0 {
		if err := decodeBody(writer, request, &body); err != nil {
			return
		}
	}
	hold := true
	if body.Hold != nil {
		hold = *body.Hold
	}

	s.updateSlot(writer, request, func(slot *domain.Slot) {
		slot.Hold = hold
	})
}

// updateSlot is the read-modify-write shared by the slot endpoints.
func (s *Server) updateSlot(writer http.ResponseWriter, request *http.Request, change func(*domain.Slot)) {
	slot, err := s.slots.Slot(request.Context(), domain.SlotID(request.PathValue("id")))
	if errors.Is(err, store.ErrNotFound) {
		writeError(writer, http.StatusNotFound, "slot not found")
		return
	}
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "cannot read slot")
		return
	}

	change(&slot)

	if err := s.slots.UpsertSlot(request.Context(), slot); err != nil {
		writeError(writer, http.StatusInternalServerError, "cannot store slot")
		return
	}
	writeJSON(writer, http.StatusOK, toSlotDTO(slot))
}

func (s *Server) acquireLease(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		SlotID    string `json:"slotId"`
		Principal string `json:"principal"`
	}
	if err := decodeBody(writer, request, &body); err != nil {
		return
	}
	if body.SlotID == "" {
		writeError(writer, http.StatusBadRequest, "slotId is required")
		return
	}

	slot, err := s.slots.Slot(request.Context(), domain.SlotID(body.SlotID))
	if errors.Is(err, store.ErrNotFound) {
		writeError(writer, http.StatusNotFound, "slot not found")
		return
	}
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "cannot read slot")
		return
	}

	if !slot.Runnable() {
		writeError(writer, http.StatusConflict, runnableReason(slot))
		return
	}

	acquired, err := s.leases.TryAcquire(lease.Request{
		Slot:      slot.ID,
		Account:   slot.Account,
		Principal: body.Principal,
	})
	if errors.Is(err, lease.ErrSlotHeld) {
		writeError(writer, http.StatusConflict, "account is already leased")
		return
	}
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "cannot acquire lease")
		return
	}

	writer.Header().Set("Location", "/leases/"+string(slot.Account))
	writeJSON(writer, http.StatusCreated, toLeaseDTO(lease.Snapshot{
		ID:         acquired.ID,
		Slot:       acquired.Slot,
		Account:    acquired.Account,
		Principal:  acquired.Principal,
		AcquiredAt: acquired.AcquiredAt,
		Deadline:   acquired.Deadline,
	}))
}

func (s *Server) releaseLease(writer http.ResponseWriter, request *http.Request) {
	account := domain.AccountID(request.PathValue("account"))
	if s.leases.ReleaseAccount(account) {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	writeError(writer, http.StatusNotFound, "account is not leased")
}

// runnableReason explains a refusal in operator terms, not in enum terms.
func runnableReason(slot domain.Slot) string {
	switch {
	case slot.Hold:
		return "slot is on hold"
	case slot.Missing:
		return "instance is missing"
	case slot.Done:
		return "slot is already done"
	default:
		return "slot is not runnable"
	}
}

// --- helpers ---------------------------------------------------------------

func decodeBody(writer http.ResponseWriter, request *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maxBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("invalid body: %v", err))
		return err
	}
	return nil
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]string{"error": message})
}
