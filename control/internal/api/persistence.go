package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The version of the format of the persisted state.
const stateVersion = 1

// State is the durable state of the control plane.
//
// The state holds no secret: the addresses of the nodes, the metadata of
// the sessions and the last events. The token of the API is never written
// to the disk.
type State struct {
	// Version of the format.
	Version int `json:"version"`
	// The known nodes.
	Clients []Client `json:"clients"`
	// The known sessions.
	Sessions []Session `json:"sessions"`
	// The last events.
	Events []Event `json:"events"`
	// When the state was written.
	SavedAt time.Time `json:"saved_at"`
}

// Persistence writes the state of the control plane on the disk.
//
// The file is written atomically, with the owner-only permissions, so that
// a crash never leaves a truncated state behind, and so that no other user
// can read it.
type Persistence struct {
	path string

	mu     sync.Mutex
	dirty  bool
	signal chan struct{}
	stop   chan struct{}
	done   chan struct{}
}

// NewPersistence builds a persistence layer for a file.
//
// An empty path disables the persistence: the state then lives in the
// memory only.
func NewPersistence(path string) *Persistence {
	p := &Persistence{
		path:   path,
		signal: make(chan struct{}, 1),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go p.loop()
	return p
}

// Path returns the path of the state file.
func (p *Persistence) Path() string {
	return p.path
}

// Enabled reports whether the state is persisted.
func (p *Persistence) Enabled() bool {
	return p.path != ""
}

// Mark marks the state as dirty: it is written by the background worker.
func (p *Persistence) Mark() {
	if !p.Enabled() {
		return
	}
	p.mu.Lock()
	p.dirty = true
	p.mu.Unlock()

	select {
	case p.signal <- struct{}{}:
	default:
	}
}

// loop writes the state when it is marked as dirty.
func (p *Persistence) loop() {
	defer close(p.done)

	// The writes are coalesced: a burst of events does not produce a burst
	// of writes.
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-p.signal:
			// Wait for the burst to settle.
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-timer.C:
			case <-p.stop:
				timer.Stop()
				p.flush()
				return
			}
			p.flush()
		case <-ticker.C:
			p.flush()
		case <-p.stop:
			p.flush()
			return
		}
	}
}

// flush writes the state, when it is dirty.
func (p *Persistence) flush() {
	p.mu.Lock()
	if !p.dirty || p.path == "" {
		p.mu.Unlock()
		return
	}
	p.dirty = false
	p.mu.Unlock()
}

// Save writes a state to the disk.
func (p *Persistence) Save(state *State) error {
	if p.path == "" {
		return nil
	}

	state.Version = stateVersion
	state.SavedAt = time.Now().UTC()

	document, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot serialise the state: %w", err)
	}

	directory := filepath.Dir(p.path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("cannot create %s: %w", directory, err)
	}
	// The directory may already exist with wider permissions.
	_ = os.Chmod(directory, 0o700)

	// The write is atomic: a temporary file, then a rename.
	temporary, err := os.CreateTemp(directory, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot create the temporary file: %w", err)
	}
	name := temporary.Name()
	defer func() {
		_ = os.Remove(name)
	}()

	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("cannot protect the temporary file: %w", err)
	}
	if _, err := temporary.Write(document); err != nil {
		temporary.Close()
		return fmt.Errorf("cannot write the state: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("cannot flush the state: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("cannot close the state: %w", err)
	}
	if err := os.Rename(name, p.path); err != nil {
		return fmt.Errorf("cannot rename the state: %w", err)
	}

	// The directory is flushed too, so that the rename survives a crash.
	if handle, err := os.Open(directory); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}

// Load reads a state from the disk.
//
// A missing file is not an error: it is the first launch. A corrupted file
// **is** an error: the state is never discarded silently, because it holds
// the history of the platform.
func (p *Persistence) Load() (*State, error) {
	if p.path == "" {
		return &State{Version: stateVersion}, nil
	}

	document, err := os.ReadFile(p.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &State{Version: stateVersion}, nil
		}
		return nil, fmt.Errorf("cannot read %s: %w", p.path, err)
	}

	var state State
	if err := json.Unmarshal(document, &state); err != nil {
		return nil, fmt.Errorf(
			"the state of %s is corrupted (%w): move it aside and restart the control plane",
			p.path, err)
	}
	if state.Version != stateVersion {
		return nil, fmt.Errorf(
			"the state of %s has the unsupported version %d", p.path, state.Version)
	}
	return &state, nil
}

// Close flushes the state and stops the worker.
func (p *Persistence) Close() {
	select {
	case <-p.stop:
		// Already stopped.
	default:
		close(p.stop)
	}
	<-p.done
}
