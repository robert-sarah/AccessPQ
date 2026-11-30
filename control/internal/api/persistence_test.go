package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheStateSurvivesARestart checks that the state of the control plane is
// restored after a restart.
func TestTheStateSurvivesARestart(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "state", "state.json")

	persistence := NewPersistence(path)
	store, err := NewStoreWith(nil, nil, persistence)
	if err != nil {
		t.Fatalf("cannot build the store: %v", err)
	}

	store.Record(Client{
		ID:          "node-1",
		Address:     "127.0.0.1:4433",
		Version:     "2.0.0",
		KeyExchange: "X25519MLKEM768",
		AEAD:        "aes-256-gcm",
		Connections: 3,
	})
	store.Report(Event{ClientID: "node-1", Kind: "heartbeat"})

	if err := store.Persist(); err != nil {
		t.Fatalf("cannot persist the state: %v", err)
	}
	store.Close()

	// The control plane restarts.
	restored, err := NewStoreWith(nil, nil, NewPersistence(path))
	if err != nil {
		t.Fatalf("cannot restore the state: %v", err)
	}
	defer restored.Close()

	clients := restored.Clients()
	if len(clients) != 1 {
		t.Fatalf("the state holds %d clients, expected 1", len(clients))
	}
	if clients[0].ID != "node-1" {
		t.Fatalf("unexpected client: %s", clients[0].ID)
	}
	if clients[0].Connections != 3 {
		t.Fatalf("the connections were lost: %d", clients[0].Connections)
	}
	if len(restored.Events(0)) != 1 {
		t.Fatalf("the events were lost: %d", len(restored.Events(0)))
	}
}

// TestTheStateFileIsPrivate checks the permissions of the state file.
func TestTheStateFileIsPrivate(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "state", "state.json")

	persistence := NewPersistence(path)
	store, err := NewStoreWith(nil, nil, persistence)
	if err != nil {
		t.Fatalf("cannot build the store: %v", err)
	}
	store.Record(Client{ID: "node-1"})
	if err := store.Persist(); err != nil {
		t.Fatalf("cannot persist the state: %v", err)
	}
	store.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("cannot stat the state: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("the state file is %04o, expected 0600", mode)
	}

	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("cannot stat the directory: %v", err)
	}
	if mode := parent.Mode().Perm(); mode != 0o700 {
		t.Fatalf("the directory is %04o, expected 0700", mode)
	}
}

// TestTheStateHoldsNoSecret checks that the token is never written to the
// disk.
func TestTheStateHoldsNoSecret(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "state.json")

	persistence := NewPersistence(path)
	store, err := NewStoreWith(nil, nil, persistence)
	if err != nil {
		t.Fatalf("cannot build the store: %v", err)
	}
	store.Record(Client{ID: "node-1", Address: "127.0.0.1:4433"})
	if err := store.Persist(); err != nil {
		t.Fatalf("cannot persist the state: %v", err)
	}
	store.Close()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read the state: %v", err)
	}
	if strings.Contains(string(content), "token") {
		t.Fatalf("the state holds a token: %s", content)
	}
}

// TestACorruptedStateIsRefused checks that the state is never discarded
// silently.
func TestACorruptedStateIsRefused(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("cannot write the state: %v", err)
	}

	persistence := NewPersistence(path)
	defer persistence.Close()

	if _, err := NewStoreWith(nil, nil, persistence); err == nil {
		t.Fatal("the corrupted state was accepted")
	}
}

// TestTheWriteIsAtomic checks that no temporary file is left behind.
func TestTheWriteIsAtomic(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "state.json")

	persistence := NewPersistence(path)
	store, err := NewStoreWith(nil, nil, persistence)
	if err != nil {
		t.Fatalf("cannot build the store: %v", err)
	}
	for i := 0; i < 5; i++ {
		store.Record(Client{ID: "node-1"})
		if err := store.Persist(); err != nil {
			t.Fatalf("cannot persist the state: %v", err)
		}
	}
	store.Close()

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("cannot list the directory: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".state-") {
			t.Fatalf("a temporary file was left behind: %s", entry.Name())
		}
	}
}

// TestTheEventsAreBounded checks that the persisted state does not grow
// without limit.
func TestTheEventsAreBounded(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "state.json")

	persistence := NewPersistence(path)
	store, err := NewStoreWith(nil, nil, persistence)
	if err != nil {
		t.Fatalf("cannot build the store: %v", err)
	}
	for i := 0; i < store.maxEvents+50; i++ {
		store.Report(Event{ClientID: "node-1", Kind: "heartbeat", Timestamp: time.Now().UTC()})
	}
	if err := store.Persist(); err != nil {
		t.Fatalf("cannot persist the state: %v", err)
	}
	store.Close()

	restored, err := NewStoreWith(nil, nil, NewPersistence(path))
	if err != nil {
		t.Fatalf("cannot restore the state: %v", err)
	}
	defer restored.Close()

	if len(restored.Events(0)) > store.maxEvents {
		t.Fatalf("the state holds %d events, expected at most %d",
			len(restored.Events(0)), store.maxEvents)
	}
}

// TestThePersistenceCanBeDisabled checks the memory only mode.
func TestThePersistenceCanBeDisabled(t *testing.T) {
	persistence := NewPersistence("")
	if persistence.Enabled() {
		t.Fatal("the persistence should be disabled")
	}
	store, err := NewStoreWith(nil, nil, persistence)
	if err != nil {
		t.Fatalf("cannot build the store: %v", err)
	}
	store.Record(Client{ID: "node-1"})
	if err := store.Persist(); err != nil {
		t.Fatalf("the persistence should be a no-op: %v", err)
	}
	store.Close()
}
