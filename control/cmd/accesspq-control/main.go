// Command accesspq-control runs the AccessPQ control plane.
//
// The control plane exposes:
//   - a JSON API used by the `accesspq control` command,
//   - a Prometheus endpoint,
//   - a gRPC service for the other components of the platform.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/accesspq/control/internal/api"
	"github.com/accesspq/control/internal/config"
	"github.com/accesspq/control/internal/grpcsvc"
	"github.com/accesspq/control/internal/metrics"
)

// defaultStatePath returns the file where the state of the control plane is
// persisted.
//
// The file lives in the home directory of the user, with the owner-only
// permissions.
func defaultStatePath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".accesspq-control", "state.json")
}

func main() {
	var (
		httpAddr    = flag.String("http", "127.0.0.1:9100", "address of the JSON API")
		grpcAddr    = flag.String("grpc", "127.0.0.1:9102", "address of the gRPC service")
		metricsAddr = flag.String("metrics", "127.0.0.1:9101", "address of the Prometheus endpoint")
		tlsCert     = flag.String("tls-cert", "", "TLS certificate of the gRPC service")
		tlsKey      = flag.String("tls-key", "", "TLS key of the gRPC service")
		logLevel    = flag.String("log-level", "info", "log level: debug, info, warn or error")
		apiToken    = flag.String("api-token", "", "token required by the write endpoints")
		directory   = flag.Bool("directory", false,
			"enable the optional identity directory (a point of trust)")
		directoryOrg = flag.String("directory-organization", "",
			"scope of the names published in the directory")
		statePath = flag.String("state", defaultStatePath(),
			"file where the state of the control plane is persisted")
		noState = flag.Bool("no-state", false,
			"keep the state in the memory only: it is lost on restart")
		showVer = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Println("accesspq-control 2.0.0")
		return
	}

	logger := newLogger(*logLevel)

	cfg := config.Config{
		HTTPAddr:              *httpAddr,
		GRPCAddr:              *grpcAddr,
		MetricsAddr:           *metricsAddr,
		TLSCert:               *tlsCert,
		TLSKey:                *tlsKey,
		APIToken:              *apiToken,
		Directory:             *directory,
		DirectoryOrganization: *directoryOrg,
		StatePath:             *statePath,
	}
	if *noState {
		cfg.StatePath = ""
	}

	if err := cfg.Validate(); err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(2)
	}

	registry := metrics.New()

	// The state of the control plane is persisted on the disk: a restart
	// never loses the history of the platform.
	var persistence *api.Persistence
	if cfg.StatePath != "" {
		persistence = api.NewPersistence(cfg.StatePath)
	}
	store, err := api.NewStoreWith(registry, logger, persistence)
	if err != nil {
		logger.Error("cannot restore the state", "error", err)
		os.Exit(2)
	}
	if persistence != nil {
		logger.Info("the state is persisted", "path", persistence.Path())
	}

	// The directory is opt-in: the control plane does not hold any identity
	// unless it is explicitly enabled.
	var identityDirectory *api.Directory
	if cfg.Directory {
		identityDirectory = api.NewDirectoryFor(registry, logger, cfg.DirectoryOrganization)
		logger.Info("the identity directory is enabled",
			"organization", cfg.DirectoryOrganization)
	}
	handler := api.NewRouterWithDirectory(store, cfg.APIToken, identityDirectory)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 3)

	// The JSON API.
	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		logger.Info("the JSON API is listening", "address", cfg.HTTPAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("the JSON API stopped: %w", err)
		}
	}()

	// The Prometheus endpoint.
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", registry.Handler())
	metricsServer := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		logger.Info("the metrics endpoint is listening", "address", cfg.MetricsAddr)
		if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("the metrics endpoint stopped: %w", err)
		}
	}()

	// The gRPC service.
	grpcServer, err := grpcsvc.New(grpcsvc.Config{
		Token:    cfg.APIToken,
		Address:  cfg.GRPCAddr,
		TLSCert:  cfg.TLSCert,
		TLSKey:   cfg.TLSKey,
		Store:    store,
		Registry: registry,
		Logger:   logger,
	})
	if err != nil {
		logger.Error("cannot start the gRPC service", "error", err)
		os.Exit(1)
	}
	go func() {
		logger.Info("the gRPC service is listening", "address", cfg.GRPCAddr)
		if err := grpcServer.Run(); err != nil {
			errCh <- fmt.Errorf("the gRPC service stopped: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err := <-errCh:
		logger.Error("a component stopped", "error", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The state is flushed before the process leaves.
	store.Close()

	_ = httpServer.Shutdown(shutdownCtx)
	_ = metricsServer.Shutdown(shutdownCtx)
	grpcServer.Stop()
}

// newLogger builds the structured logger.
func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
