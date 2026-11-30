package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// publish posts an entry in the directory.
func publish(t *testing.T, handler http.Handler, token string, entry DirectoryEntry) *httptest.ResponseRecorder {
	t.Helper()

	body, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("cannot serialise the entry: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/directory/identities", bytes.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// lookup resolves a name in the directory.
func lookup(t *testing.T, handler http.Handler, token, name string) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, "/api/v1/directory/identities?name="+name, nil)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestTheDirectoryIsDisabledByDefault(t *testing.T) {
	store := NewStore(nil, nil)
	handler := NewRouter(store, "")

	recorder := publish(t, handler, "", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "0123456789abcdef",
		Public:      json.RawMessage(`{"name":"alice"}`),
	})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("the directory answered %d, expected 404", recorder.Code)
	}
}

func TestAnIdentityIsPublishedAndResolved(t *testing.T) {
	store := NewStore(nil, nil)
	directory := NewDirectory(store.registry, nil)
	handler := NewRouterWithDirectory(store, "", directory)

	recorder := publish(t, handler, "", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "0123456789abcdef",
		Public:      json.RawMessage(`{"name":"alice","ed25519":[1]}`),
	})
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("the publication answered %d: %s", recorder.Code, recorder.Body.String())
	}

	recorder = lookup(t, handler, "", "alice")
	if recorder.Code != http.StatusOK {
		t.Fatalf("the lookup answered %d: %s", recorder.Code, recorder.Body.String())
	}

	var entry DirectoryEntry
	if err := json.Unmarshal(recorder.Body.Bytes(), &entry); err != nil {
		t.Fatalf("cannot decode the answer: %v", err)
	}
	if entry.Identifier != "alice@0123456789abcdef" {
		t.Fatalf("unexpected identifier: %s", entry.Identifier)
	}
	// The public identity is stored verbatim.
	var public map[string]any
	if err := json.Unmarshal(entry.Public, &public); err != nil {
		t.Fatalf("the public identity is not valid JSON: %v", err)
	}
	if public["name"] != "alice" {
		t.Fatalf("the public identity was altered: %s", entry.Public)
	}
}

func TestANameCannotBeTakenOver(t *testing.T) {
	store := NewStore(nil, nil)
	directory := NewDirectory(store.registry, nil)
	handler := NewRouterWithDirectory(store, "", directory)

	recorder := publish(t, handler, "", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "0123456789abcdef",
		Public:      json.RawMessage(`{"name":"alice"}`),
	})
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("the publication answered %d", recorder.Code)
	}

	// Another identity wants the same name: the directory refuses.
	recorder = publish(t, handler, "", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "fedcba9876543210",
		Public:      json.RawMessage(`{"name":"alice"}`),
	})
	if recorder.Code != http.StatusConflict {
		t.Fatalf("the takeover answered %d, expected 409", recorder.Code)
	}

	// The same identity may refresh its own entry.
	recorder = publish(t, handler, "", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "0123456789abcdef",
		Public:      json.RawMessage(`{"name":"alice","label":"work"}`),
	})
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("the refresh answered %d", recorder.Code)
	}
	if directory.Len() != 1 {
		t.Fatalf("the directory holds %d entries, expected 1", directory.Len())
	}
}

func TestTheSameNameInTwoOrganizationsIsAccepted(t *testing.T) {
	store := NewStore(nil, nil)
	directory := NewDirectoryFor(store.registry, nil, "")
	handler := NewRouterWithDirectory(store, "", directory)

	// The scope of the server is empty: the client chooses its scope.
	for _, organization := range []string{"alpha", "beta"} {
		recorder := publish(t, handler, "", DirectoryEntry{
			Name:         "alice",
			Fingerprint:  "0123456789abcdef",
			Public:       json.RawMessage(`{"name":"alice"}`),
			Organization: organization,
		})
		if recorder.Code != http.StatusAccepted {
			t.Fatalf("the publication in %s answered %d", organization, recorder.Code)
		}
	}
}

func TestTheDirectoryRequiresTheToken(t *testing.T) {
	store := NewStore(nil, nil)
	directory := NewDirectory(store.registry, nil)
	handler := NewRouterWithDirectory(store, "secret", directory)

	recorder := publish(t, handler, "", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "0123456789abcdef",
		Public:      json.RawMessage(`{"name":"alice"}`),
	})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("the publication answered %d, expected 401", recorder.Code)
	}

	recorder = publish(t, handler, "secret", DirectoryEntry{
		Name:        "alice",
		Fingerprint: "0123456789abcdef",
		Public:      json.RawMessage(`{"name":"alice"}`),
	})
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("the publication answered %d", recorder.Code)
	}
}

func TestAnInvalidEntryIsRejected(t *testing.T) {
	store := NewStore(nil, nil)
	directory := NewDirectory(store.registry, nil)
	handler := NewRouterWithDirectory(store, "", directory)

	for _, entry := range []DirectoryEntry{
		{Fingerprint: "0123456789abcdef", Public: json.RawMessage(`{}`)},
		{Name: "alice", Public: json.RawMessage(`{}`)},
		{Name: "alice", Fingerprint: "0123456789abcdef"},
	} {
		recorder := publish(t, handler, "", entry)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("the publication of %+v answered %d, expected 400", entry, recorder.Code)
		}
	}
}

func TestTheDirectoryIsListed(t *testing.T) {
	store := NewStore(nil, nil)
	directory := NewDirectory(store.registry, nil)
	handler := NewRouterWithDirectory(store, "", directory)

	for _, name := range []string{"bob", "alice"} {
		publish(t, handler, "", DirectoryEntry{
			Name:        name,
			Fingerprint: name + "-fingerprint",
			Public:      json.RawMessage(`{"name":"` + name + `"}`),
		})
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/directory/identities", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("the listing answered %d", recorder.Code)
	}

	var answer struct {
		Identities []DirectoryEntry `json:"identities"`
		Count      int              `json:"count"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("cannot decode the answer: %v", err)
	}
	if answer.Count != 2 {
		t.Fatalf("the directory holds %d entries, expected 2", answer.Count)
	}
	if answer.Identities[0].Name != "alice" {
		t.Fatalf("the entries are not sorted: %s", answer.Identities[0].Name)
	}
}
