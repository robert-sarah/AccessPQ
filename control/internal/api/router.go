package api

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/accesspq/control/internal/metrics"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// NewRouter builds the HTTP handler of the JSON API.
func NewRouter(store *Store, token string) http.Handler {
	return NewRouterWithDirectory(store, token, nil)
}

// NewRouterWithDirectory builds the HTTP handler of the JSON API, with an
// optional directory.
//
// The directory is opt-in: without it, the control plane does not hold any
// identity, and the names of the peers are never resolved by a server. The
// directory is a point of trust, and it must be chosen explicitly.
func NewRouterWithDirectory(store *Store, token string, directory *Directory) http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.Recoverer)
	router.Use(requestLogger(store.registry))
	router.Use(middleware.Timeout(30 * time.Second))

	router.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	router.Get("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, store.Status())
	})

	router.Get("/api/v1/clients", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"clients": store.Clients(),
			"count":   len(store.Clients()),
		})
	})

	router.Get("/api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"sessions": store.Sessions(),
			"count":    len(store.Sessions()),
		})
	})

	router.Get("/api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		limit := 0
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if _, err := fmtSscan(raw, &limit); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_limit", err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"events": store.Events(limit),
			"count":  len(store.Events(limit)),
		})
	})

	// The write endpoints require the token when one is configured.
	protected := chi.NewRouter()
	protected.Use(requireToken(token))
	protected.Post("/api/v1/clients", func(w http.ResponseWriter, r *http.Request) {
		var client Client
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&client); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		if client.ID == "" {
			writeError(w, http.StatusBadRequest, "invalid_body", "the client identifier is required")
			return
		}
		store.Record(client)
		store.registry.Events.Inc()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "recorded"})
	})
	protected.Post("/api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		var event Event
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&event); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		if event.Kind == "" {
			event.Kind = "event"
		}
		store.Report(event)
		store.registry.Events.Inc()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "recorded"})
	})
	// The directory is installed only when it is enabled.
	if directory != nil {
		registerDirectory(protected, directory)
	}

	router.Mount("/", protected)

	return router
}

// requestLogger counts the requests and measures their latency.
func requestLogger(registry *metrics.Registry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			route := chi.RouteContext(r.Context()).RoutePattern()
			if route == "" {
				route = "unknown"
			}
			next.ServeHTTP(w, r)
			registry.Requests.WithLabelValues(r.Method, route).Inc()
			registry.Latency.WithLabelValues(r.Method, route).Observe(time.Since(start).Seconds())
		})
	}
}

// maxDrain is the number of bytes that are read from the body of a
// refused request.
//
// The body is drained so that the client receives the answer instead of a
// reset connection, but the drain is bounded: a client that sends a huge
// body must not be able to keep the server busy.
const maxDrain = 64 * 1024

// requireToken rejects the requests that do not carry the expected token.
func requireToken(token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if token == "" {
				next.ServeHTTP(w, r)
				return
			}
			provided := r.Header.Get("Authorization")
			expected := "Bearer " + token
			if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
				// The body is drained before the refusal: a client that
				// is still sending would see the connection reset, and
				// would never read the answer.
				//
				// The drain is bounded: a client that sends a huge body
				// must not be able to turn the refusal into a denial of
				// service.
				_, _ = io.CopyN(io.Discard, r.Body, maxDrain)
				_ = r.Body.Close()
				writeError(w, http.StatusUnauthorized, "unauthorized",
					"a valid bearer token is required")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// writeJSON writes a JSON answer.
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		slog.Error("cannot write the answer", "error", err)
	}
}

// writeError writes a JSON error.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

// fmtSscan parses an integer from a string.
func fmtSscan(value string, out *int) (int, error) {
	parsed := 0
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, errInvalidNumber
		}
		parsed = parsed*10 + int(digit-'0')
		if parsed > 1_000_000 {
			return 0, errInvalidNumber
		}
	}
	*out = parsed
	return 1, nil
}
