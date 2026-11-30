// Package api implements the JSON API of the control plane.
package api

import (
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/accesspq/control/internal/metrics"
)

// Client describes a node that reports to the control plane.
type Client struct {
	// Identifier of the node.
	ID string `json:"id"`
	// Address of the node.
	Address string `json:"address"`
	// Version of the software.
	Version string `json:"version"`
	// Key exchange group negotiated by the node.
	KeyExchange string `json:"key_exchange"`
	// AEAD used by the node.
	AEAD string `json:"aead"`
	// Number of open connections.
	Connections int `json:"connections"`
	// When the node was seen for the last time.
	LastSeen time.Time `json:"last_seen"`
	// When the node registered itself.
	RegisteredAt time.Time `json:"registered_at"`
}

// Session describes an established session.
type Session struct {
	// Identifier of the session.
	ID string `json:"id"`
	// Identifier of the node that hosts the session.
	ClientID string `json:"client_id"`
	// Address of the peer.
	Peer string `json:"peer"`
	// Protocol used: apq-mp or apq-ft.
	Protocol string `json:"protocol"`
	// Number of bytes transferred.
	Bytes uint64 `json:"bytes"`
	// Number of messages exchanged.
	Messages uint64 `json:"messages"`
	// When the session was opened.
	OpenedAt time.Time `json:"opened_at"`
	// When the session was closed.
	ClosedAt *time.Time `json:"closed_at,omitempty"`
}

// Event is a report sent by a node.
type Event struct {
	// Identifier of the node.
	ClientID string `json:"client_id"`
	// Kind of the event: heartbeat, session, error.
	Kind string `json:"kind"`
	// Free form detail.
	Detail string `json:"detail,omitempty"`
	// When the event was produced.
	Timestamp time.Time `json:"timestamp"`
	// Sessions attached to the event.
	Sessions []Session `json:"sessions,omitempty"`
}

// Store holds the state of the control plane.
type Store struct {
	mu sync.RWMutex

	clients  map[string]*Client
	sessions map[string]*Session
	events   []Event

	registry *metrics.Registry
	logger   *slog.Logger

	// maxEvents bounds the number of retained events.
	maxEvents int
	// sessionTTL is the duration after which a session is considered closed.
	sessionTTL time.Duration
	// persistence writes the state on the disk, optional.
	persistence *Persistence
}

// NewStore builds a store.
//
// The state lives in the memory. When a persistence layer is given, the
// store is loaded from the disk, and it is written back after every
// change.
func NewStore(registry *metrics.Registry, logger *slog.Logger) *Store {
	store, err := NewStoreWith(registry, logger, nil)
	if err != nil {
		// Without a persistence layer, the store cannot fail.
		panic(err)
	}
	return store
}

// NewStoreWith builds a store, and restores the state it holds.
func NewStoreWith(
	registry *metrics.Registry, logger *slog.Logger, persistence *Persistence) (*Store, error) {
	if registry == nil {
		registry = metrics.New()
	}
	if logger == nil {
		logger = slog.Default()
	}
	store := &Store{
		clients:     map[string]*Client{},
		sessions:    map[string]*Session{},
		registry:    registry,
		logger:      logger,
		maxEvents:   1024,
		sessionTTL:  5 * time.Minute,
		persistence: persistence,
	}

	// The state is restored from the disk, when there is one.
	if persistence != nil && persistence.Enabled() {
		state, err := persistence.Load()
		if err != nil {
			return nil, err
		}
		store.restore(state)
	}
	return store, nil
}

// restore loads a state that was persisted.
func (s *Store) restore(state *State) {
	for _, client := range state.Clients {
		cp := client
		s.clients[cp.ID] = &cp
	}
	for _, session := range state.Sessions {
		cp := session
		s.sessions[cp.ID] = &cp
	}
	if len(state.Events) > s.maxEvents {
		state.Events = state.Events[len(state.Events)-s.maxEvents:]
	}
	s.events = state.Events
	s.updateMetricsLocked()
}

// Persist writes the state on the disk.
func (s *Store) Persist() error {
	if s.persistence == nil || !s.persistence.Enabled() {
		return nil
	}
	state := State{
		Version:  stateVersion,
		Clients:  s.Clients(),
		Sessions: s.Sessions(),
		Events:   s.Events(0),
	}
	return s.persistence.Save(&state)
}

// MarkDirty schedules the writing of the state.
func (s *Store) MarkDirty() {
	if s.persistence == nil {
		return
	}
	s.persistence.Mark()
}

// Close flushes the state on the disk.
func (s *Store) Close() {
	if s.persistence == nil {
		return
	}
	if err := s.Persist(); err != nil {
		s.logger.Error("cannot persist the state", "error", err)
	}
	s.persistence.Close()
}

// Record registers or refreshes a node.
func (s *Store) Record(client Client) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	if existing, ok := s.clients[client.ID]; ok {
		existing.Address = client.Address
		existing.Version = client.Version
		existing.KeyExchange = client.KeyExchange
		existing.AEAD = client.AEAD
		existing.Connections = client.Connections
		existing.LastSeen = now
	} else {
		client.RegisteredAt = now
		client.LastSeen = now
		cp := client
		s.clients[client.ID] = &cp
	}
	s.updateMetricsLocked()
	s.MarkDirty()
}

// Report records an event and the sessions it carries.
func (s *Store) Report(event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	s.events = append(s.events, event)
	if len(s.events) > s.maxEvents {
		s.events = s.events[len(s.events)-s.maxEvents:]
	}

	for i := range event.Sessions {
		session := event.Sessions[i]
		if session.OpenedAt.IsZero() {
			session.OpenedAt = time.Now().UTC()
		}
		existing, ok := s.sessions[session.ID]
		if !ok {
			cp := session
			s.sessions[session.ID] = &cp
			continue
		}
		existing.Bytes = session.Bytes
		existing.Messages = session.Messages
		existing.Peer = session.Peer
		existing.Protocol = session.Protocol
		existing.ClosedAt = session.ClosedAt
	}
	s.updateMetricsLocked()
	s.MarkDirty()
}

// Clients returns the known nodes, sorted by identifier.
func (s *Store) Clients() []Client {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Client, 0, len(s.clients))
	for _, client := range s.clients {
		out = append(out, *client)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Sessions returns the known sessions, sorted by identifier.
func (s *Store) Sessions() []Session {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Session, 0, len(s.sessions))
	for _, session := range s.sessions {
		out = append(out, *session)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Events returns the last events.
func (s *Store) Events(limit int) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if limit <= 0 || limit > len(s.events) {
		limit = len(s.events)
	}
	out := make([]Event, limit)
	copy(out, s.events[len(s.events)-limit:])
	return out
}

// Status describes the state of the control plane.
type Status struct {
	Version         string    `json:"version"`
	UptimeSeconds   float64   `json:"uptime_seconds"`
	Healthy         bool      `json:"healthy"`
	Connections     int       `json:"connections"`
	Sessions        int       `json:"sessions"`
	Clients         int       `json:"clients"`
	Events          int       `json:"events"`
	StartedAt       time.Time `json:"started_at"`
	ProtocolVersion string    `json:"protocol_version"`
}

// Status returns the status of the control plane.
func (s *Store) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return Status{
		Version:         "2.0.0",
		UptimeSeconds:   s.registry.Uptime().Seconds(),
		Healthy:         true,
		Connections:     s.registry.ConnectionCount(),
		Sessions:        len(s.sessions),
		Clients:         len(s.clients),
		Events:          len(s.events),
		StartedAt:       s.registry.StartedAt.UTC(),
		ProtocolVersion: "accesspq/2",
	}
}

// updateMetricsLocked refreshes the gauges. The caller holds the lock.
func (s *Store) updateMetricsLocked() {
	connections := 0
	for _, client := range s.clients {
		connections += client.Connections
	}
	s.registry.SetCounts(connections, len(s.sessions), len(s.clients))
}
