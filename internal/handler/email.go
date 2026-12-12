package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

func emailActor(r *http.Request) api.Actor {
	a := api.Actor{SessionID: actorSessionID(r)}
	if u := httpmw.User(r.Context()); u != nil {
		a.UserID = u.ID
	}
	return a
}

// Email inputs are flat string objects. Parse keys before unmarshalling so
// duplicate or case-variant keys cannot select a different value downstream.
func (h *Handler) decodeEmailJSON(w http.ResponseWriter, r *http.Request, v any, allowed ...string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		h.writeError(w, domain.ErrInvalidJSON.WithMessage("Expected one JSON object"))
		return false
	}
	values := map[string]json.RawMessage{}
	keys := map[string]bool{}
	for _, key := range allowed {
		keys[key] = true
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			h.writeError(w, domain.ErrInvalidJSON)
			return false
		}
		key, ok := t.(string)
		if !ok || !keys[key] {
			h.writeError(w, domain.ErrInvalidJSON.WithMessage(fmt.Sprintf("Unknown field %q", key)))
			return false
		}
		if values[key] != nil {
			h.writeError(w, domain.ErrInvalidJSON.WithMessage(fmt.Sprintf("Duplicate field %q", key)))
			return false
		}
		var value string
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil || string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
			h.writeError(w, domain.ErrInvalidJSON.WithMessage("Fields must be strings"))
			return false
		}
		values[key] = raw
	}
	if _, err := d.Token(); err != nil {
		h.writeError(w, domain.ErrInvalidJSON)
		return false
	}
	if err := d.Decode(new(any)); err != io.EOF {
		h.writeError(w, domain.ErrInvalidJSON.WithMessage("Expected one JSON object"))
		return false
	}
	raw, err := json.Marshal(values)
	if err != nil || json.Unmarshal(raw, v) != nil {
		h.writeError(w, domain.ErrInvalidJSON)
		return false
	}
	return true
}

// RequestEmailChange mails confirmation codes to both account addresses.
func (h *Handler) RequestEmailChange(w http.ResponseWriter, r *http.Request) {
	var body httpapi.RequestEmailChangeRequest
	if !h.decodeEmailJSON(w, r, &body, "newEmail", "password") {
		return
	}
	result, err := h.services.Email.RequestEmailChange(r.Context(), api.RequestEmailChangeInput{
		Actor: emailActor(r), NewEmail: body.NewEmail, Password: body.Password,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// ConfirmEmailChange clears browser credentials after the transaction commits.
func (h *Handler) ConfirmEmailChange(w http.ResponseWriter, r *http.Request) {
	var body httpapi.ConfirmEmailChangeRequest
	if !h.decodeEmailJSON(w, r, &body, "requestId", "currentEmailCode", "newEmailCode") {
		return
	}
	if err := h.services.Email.ConfirmEmailChange(r.Context(), api.ConfirmEmailChangeInput{
		Actor: emailActor(r), RequestID: body.RequestID, CurrentEmailCode: body.CurrentEmailCode, NewEmailCode: body.NewEmailCode,
	}); err != nil {
		h.writeError(w, err)
		return
	}
	if !h.clearSessionCookies(w, r) {
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.AuthenticationResponse{Step: api.StepSignIn, Message: "Email changed. Sign in again."})
}

// ResendEmailChange rotates only the selected mailbox's code.
func (h *Handler) ResendEmailChange(w http.ResponseWriter, r *http.Request) {
	var body httpapi.ResendEmailChangeRequest
	if !h.decodeEmailJSON(w, r, &body, "requestId", "destination") {
		return
	}
	result, err := h.services.Email.ResendEmailChange(r.Context(), api.ResendEmailChangeInput{
		Actor: emailActor(r), RequestID: body.RequestID, Destination: string(body.Destination),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// CancelEmailChange cancels a pending request in its initiating browser session.
func (h *Handler) CancelEmailChange(w http.ResponseWriter, r *http.Request) {
	if err := h.services.Email.CancelEmailChange(r.Context(), api.CancelEmailChangeInput{Actor: emailActor(r), RequestID: r.PathValue("requestID")}); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
