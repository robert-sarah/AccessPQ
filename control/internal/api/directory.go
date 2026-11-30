package api

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/accesspq/control/internal/metrics"
	"github.com/go-chi/chi/v5"
)

// DirectoryEntry is an identity published in the directory.
type DirectoryEntry struct {
	// Name is the display name chosen by the publisher.
	Name string `json:"name"`
	// Fingerprint is the short fingerprint of the public identity.
	Fingerprint string `json:"fingerprint"`
	// Identifier is the full identifier, name@fingerprint.
	Identifier string `json:"identifier"`
	// Public holds the public part of the identity.
	Public json.RawMessage `json:"public"`
	// Organization is an optional scope, for the organizations that host
	// several directories.
	Organization string `json:"organization,omitempty"`
	// PublishedAt is the time of the publication.
	PublishedAt time.Time `json:"published_at"`
	// LastSeen is the time of the last publication.
	LastSeen time.Time `json:"last_seen"`
}

// ErrNameTaken is returned when a name is already used by another identity.
var ErrNameTaken = errors.New("the name is already taken by another identity")

// Directory is an opt-in registry of the identities.
//
// The directory resolves a name into a public identity. The name is unique
// inside the scope of the directory: two identities cannot share it. The
// publisher of an entry may refresh it, but it cannot take over the name
// of another identity.
type Directory struct {
	mu sync.RWMutex

	// entries, keyed by the lowercased name of the scope.
	entries map[string]DirectoryEntry
	// registry holds the metrics.
	registry *metrics.Registry
	// logger writes the events.
	logger *slog.Logger
	// maxEntries bounds the number of entries.
	maxEntries int
	// organization is the scope of the names, imposed by the server.
	organization string
}

// NewDirectory builds an empty directory.
func NewDirectory(registry *metrics.Registry, logger *slog.Logger) *Directory {
	return NewDirectoryFor(registry, logger, "")
}

// NewDirectoryFor builds an empty directory, with a fixed scope.
//
// The scope is imposed by the server: a client cannot publish an identity
// in the scope of another organization.
func NewDirectoryFor(registry *metrics.Registry, logger *slog.Logger, organization string) *Directory {
	if registry == nil {
		registry = metrics.New()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Directory{
		entries:      map[string]DirectoryEntry{},
		registry:     registry,
		logger:       logger,
		maxEntries:   10000,
		organization: organization,
	}
}

// key builds the storage key of an entry.
func directoryKey(organization, name string) string {
	return strings.ToLower(organization + "\x00" + name)
}

// Publish registers or refreshes an entry.
//
// The name of the entry must be free, or already owned by the same
// fingerprint: a name cannot be taken over by another identity.
func (d *Directory) Publish(entry DirectoryEntry) (DirectoryEntry, error) {
	entry.Name = strings.TrimSpace(entry.Name)
	entry.Fingerprint = strings.ToLower(strings.TrimSpace(entry.Fingerprint))
	if entry.Name == "" {
		return DirectoryEntry{}, errors.New("the name is required")
	}
	if entry.Fingerprint == "" {
		return DirectoryEntry{}, errors.New("the fingerprint is required")
	}
	trimmed := bytes.TrimSpace(entry.Public)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return DirectoryEntry{}, errors.New("the public identity is required")
	}
	if !json.Valid(trimmed) {
		return DirectoryEntry{}, errors.New("the public identity is not valid JSON")
	}

	// The scope is imposed by the server.
	entry.Organization = d.organization

	d.mu.Lock()
	defer d.mu.Unlock()

	key := directoryKey(entry.Organization, entry.Name)
	if existing, ok := d.entries[key]; ok {
		// The same identity may refresh its own entry.
		if subtle.ConstantTimeCompare([]byte(existing.Fingerprint), []byte(entry.Fingerprint)) != 1 {
			return DirectoryEntry{}, ErrNameTaken
		}
		entry.PublishedAt = existing.PublishedAt
	} else {
		if len(d.entries) >= d.maxEntries {
			return DirectoryEntry{}, errors.New("the directory is full")
		}
		entry.PublishedAt = time.Now().UTC()
	}
	entry.LastSeen = time.Now().UTC()
	if entry.Identifier == "" {
		entry.Identifier = entry.Name + "@" + entry.Fingerprint
	}
	d.entries[key] = entry
	d.registry.DirectoryEntries.Set(float64(len(d.entries)))
	d.logger.Info("directory entry published",
		"name", entry.Name,
		"fingerprint", entry.Fingerprint,
		"organization", entry.Organization,
	)
	return entry, nil
}

// Lookup resolves a name.
//
// The scope of the server is imposed: a client cannot look a name up in the
// scope of another organisation.
func (d *Directory) Lookup(organization, name string) (DirectoryEntry, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if organization == "" {
		organization = d.organization
	}
	entry, ok := d.entries[directoryKey(organization, name)]
	return entry, ok
}

// LookupFingerprint resolves a fingerprint.
func (d *Directory) LookupFingerprint(fingerprint string) (DirectoryEntry, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	for _, entry := range d.entries {
		if entry.Fingerprint == fingerprint {
			return entry, true
		}
	}
	return DirectoryEntry{}, false
}

// Entries returns the entries of the directory, sorted by name.
func (d *Directory) Entries() []DirectoryEntry {
	d.mu.RLock()
	defer d.mu.RUnlock()

	out := make([]DirectoryEntry, 0, len(d.entries))
	for _, entry := range d.entries {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Fingerprint < out[j].Fingerprint
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Len returns the number of entries.
func (d *Directory) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.entries)
}

// registerDirectory installs the routes of the directory.
//
// The routes are installed on the protected router: the write endpoints
// require the token, exactly like the other write endpoints.
func registerDirectory(router chi.Router, directory *Directory) {
	router.Post("/api/v1/directory/identities", func(w http.ResponseWriter, r *http.Request) {
		var entry DirectoryEntry
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&entry); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		published, err := directory.Publish(entry)
		if err != nil {
			if errors.Is(err, ErrNameTaken) {
				writeError(w, http.StatusConflict, "name_taken", err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_entry", err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, published)
	})

	router.Get("/api/v1/directory/identities", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		organization := strings.TrimSpace(r.URL.Query().Get("organization"))
		fingerprint := strings.TrimSpace(r.URL.Query().Get("fingerprint"))

		switch {
		case name != "":
			entry, ok := directory.Lookup(organization, name)
			if !ok {
				writeError(w, http.StatusNotFound, "not_found",
					fmt.Sprintf("no identity is published under the name %q", name))
				return
			}
			writeJSON(w, http.StatusOK, entry)
		case fingerprint != "":
			entry, ok := directory.LookupFingerprint(fingerprint)
			if !ok {
				writeError(w, http.StatusNotFound, "not_found",
					fmt.Sprintf("no identity is published under the fingerprint %q", fingerprint))
				return
			}
			writeJSON(w, http.StatusOK, entry)
		default:
			entries := directory.Entries()
			writeJSON(w, http.StatusOK, map[string]any{
				"identities": entries,
				"count":      len(entries),
			})
		}
	})
}
