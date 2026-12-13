// Command rpd runs the reverse proxy and its dashboard.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"reverseproxy/internal/auth"
	"reverseproxy/internal/config"
	"reverseproxy/internal/proxy"
	"reverseproxy/internal/server"
	"reverseproxy/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" { // used by Docker
		os.Exit(healthcheck())
	}
	if err := run(); err != nil {
		slog.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.AdminPassword == "" {
		slog.Warn("ADMIN_PASSWORD is not set: nothing is proxied until it is")
		ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
		return serve(ctx, cfg, server.SetupNotice(), ok)
	}

	st, err := store.Open(cfg.DataDir, cfg.LogKeep)
	if err != nil {
		return err
	}
	defer st.Close()
	am, err := auth.NewManager(cfg.JWTSecret, cfg.AdminPassword, st)
	if err != nil {
		return err
	}
	engine := proxy.NewEngine(cfg, st.Log)
	srv, err := server.New(ctx, cfg, st, am, engine)
	if err != nil {
		return err
	}
	go engine.RunHealthChecks(ctx)
	slog.Info("starting", "dashboard", cfg.AdminOrigin(), "port", cfg.Port)
	return serve(ctx, cfg, srv, srv.Internal())
}

// serve runs both listeners until ctx ends or one of them fails.
func serve(ctx context.Context, cfg *config.Config, publicHandler, internalHandler http.Handler) (err error) {
	// There is no overall read or write timeout: SSE streams, WebSockets and
	// large uploads may stay open for as long as both sides want.
	public := &http.Server{Addr: ":" + cfg.Port, Handler: publicHandler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	internal := &http.Server{Addr: ":" + cfg.InternalPort, Handler: internalHandler, ReadHeaderTimeout: 5 * time.Second}

	failed := make(chan error, 2)
	for _, s := range []*http.Server{public, internal} {
		go func() {
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}

	select {
	case err = <-failed:
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	grace, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, s := range []*http.Server{public, internal} {
		if s.Shutdown(grace) != nil {
			s.Close() // long-lived streams do not end by themselves
		}
	}
	return err
}

func healthcheck() int {
	port := os.Getenv("INTERNAL_PORT")
	if port == "" {
		port = "8081"
	}
	client := http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
