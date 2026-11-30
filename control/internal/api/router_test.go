package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/accesspq/control/internal/metrics"
)

// newTestRouter builds a router backed by an empty store.
func newTestRouter(t *testing.T, token string) http.Handler {
	t.Helper()
	registry := metrics.New()
	store := NewStore(registry, nil)
	return NewRouter(store, token)
}

// TestStatusEndpoint checks the status endpoint.
func TestStatusEndpoint(t *testing.T) {
	router := newTestRouter(t, "")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}

	var status Status
	if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
		t.Fatalf("cannot decode the answer: %v", err)
	}
	if status.Version == "" {
		t.Error("the version is missing")
	}
	if !status.Healthy {
		t.Error("the control plane should be healthy")
	}
}

// TestHealthEndpoint checks the health endpoint.
func TestHealthEndpoint(t *testing.T) {
	router := newTestRouter(t, "")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}
}

// TestClientLifecycle checks that a node can register itself and be listed.
func TestClientLifecycle(t *testing.T) {
	router := newTestRouter(t, "")

	body, _ := json.Marshal(Client{
		ID:          "node-1",
		Address:     "127.0.0.1:4433",
		Version:     "2.0.0",
		KeyExchange: "X25519MLKEM768",
		AEAD:        "aes-256-gcm",
		Connections: 2,
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost, "/api/v1/clients", bytes.NewReader(body)))

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}

	var answer struct {
		Clients []Client `json:"clients"`
		Count   int      `json:"count"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("cannot decode the answer: %v", err)
	}
	if answer.Count != 1 || len(answer.Clients) != 1 {
		t.Fatalf("expected one client, got %d", answer.Count)
	}
	if answer.Clients[0].KeyExchange != "X25519MLKEM768" {
		t.Errorf("the key exchange group was lost: %+v", answer.Clients[0])
	}
}

// TestTokenIsRequired checks that the write endpoints are protected.
func TestTokenIsRequired(t *testing.T) {
	router := newTestRouter(t, "s3cret")

	body, _ := json.Marshal(Client{ID: "node-1"})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost, "/api/v1/clients", bytes.NewReader(body)))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recorder.Code)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/clients", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer s3cret")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", recorder.Code, recorder.Body.String())
	}
}

// TestInvalidBodyIsRejected checks the validation of the request bodies.
func TestInvalidBodyIsRejected(t *testing.T) {
	router := newTestRouter(t, "")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost, "/api/v1/clients", bytes.NewReader([]byte("{"))))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recorder.Code)
	}

	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost, "/api/v1/clients", bytes.NewReader([]byte("{}"))))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recorder.Code)
	}
}

// TestEventsAreRecorded checks that the events are stored and returned.
func TestEventsAreRecorded(t *testing.T) {
	router := newTestRouter(t, "")

	body, _ := json.Marshal(Event{
		ClientID: "node-1",
		Kind:     "heartbeat",
		Sessions: []Session{{
			ID:       "session-1",
			ClientID: "node-1",
			Peer:     "10.0.0.1:4433",
			Protocol: "apq-mp",
			Bytes:    10,
			Messages: 2,
		}},
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost, "/api/v1/events", bytes.NewReader(body)))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil))
	var answer struct {
		Sessions []Session `json:"sessions"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("cannot decode the answer: %v", err)
	}
	if len(answer.Sessions) != 1 || answer.Sessions[0].Bytes != 10 {
		t.Fatalf("the session was lost: %+v", answer.Sessions)
	}
}
