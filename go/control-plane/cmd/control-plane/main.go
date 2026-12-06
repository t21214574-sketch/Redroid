// Command control-plane serves the operator queue API.
//
// Configuration is environment-only, as the project standard requires; there are
// no flags and no config file yet, because the only three knobs are the listen
// address, the lease TTL and the optional one-time import.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"redroid-farm/control-plane/internal/api"
	"redroid-farm/control-plane/internal/lease"
	"redroid-farm/control-plane/internal/legacy"
	"redroid-farm/control-plane/internal/store"
	"redroid-farm/control-plane/internal/webui"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	address := envOr("FARM_HTTP_ADDR", "127.0.0.1:8080")
	leaseTTL := envDuration(logger, "FARM_LEASE_TTL", 15*time.Minute)

	slots, closeStore, err := openStore(logger)
	if err != nil {
		logger.Error("cannot open the queue store", "error", err)
		os.Exit(1)
	}
	if closeStore != nil {
		defer func() {
			if closeErr := closeStore(); closeErr != nil {
				logger.Warn("closing the queue store", "error", closeErr)
			}
		}()
	}

	if path := os.Getenv("FARM_LEGACY_IMPORT"); path != "" {
		if err := importLegacy(logger, path, slots); err != nil {
			logger.Error("legacy import failed", "path", path, "error", err)
			os.Exit(1)
		}
	}

	manager := lease.New(leaseTTL, time.Now)
	server := &http.Server{
		Addr:              address,
		Handler:           api.New(slots, manager, time.Now).WithPanel(webui.Handler()).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("listening", "addr", address, "leaseTTL", leaseTTL.String())
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()

	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		logger.Error("shutdown failed", "error", err)
	}
	logger.Info("stopped")
}

// openStore picks the durable store when a path is configured and falls back to
// memory otherwise.
//
// The fallback is loud on purpose: an in-memory queue loses operator marks on
// restart, which is acceptable for a demo and never for the farm.
func openStore(logger *slog.Logger) (store.Store, func() error, error) {
	path := os.Getenv("FARM_STORE")
	if path == "" {
		logger.Warn("FARM_STORE is unset: the queue lives in memory and will be lost on restart")
		return store.NewMemory(), nil, nil
	}

	database, err := store.OpenSQLite(path)
	if err != nil {
		return nil, nil, err
	}
	logger.Info("queue store opened", "path", path)
	return database, database.Close, nil
}

// importLegacy loads a MuMu panel data file into the queue.
//
// Warnings are logged one per skipped row: an import that silently drops operator
// work is worse than one that refuses to start.
func importLegacy(logger *slog.Logger, path string, target store.Store) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			logger.Warn("closing legacy file", "error", closeErr)
		}
	}()

	report, err := legacy.Import(context.Background(), file, target)
	if err != nil {
		return err
	}

	logger.Info("legacy import finished",
		"rows", report.Rows,
		"imported", report.Imported,
		"skipped", report.Skipped,
		"names", report.Names,
	)
	for _, warning := range report.Warnings {
		logger.Warn("import warning", "detail", warning)
	}
	return nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envDuration(logger *slog.Logger, key string, fallback time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		logger.Warn("invalid duration, keeping the default", "key", key, "raw", raw)
		return fallback
	}
	return parsed
}
