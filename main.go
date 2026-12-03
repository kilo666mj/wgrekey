// Command wgrekey rotates WireGuard preshared keys from ML-KEM exchanges.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kilo666mj/wgrekey/internal/config"
	"github.com/kilo666mj/wgrekey/internal/metrics"
	"github.com/kilo666mj/wgrekey/internal/rotate"
	"github.com/kilo666mj/wgrekey/internal/server"
	"github.com/kilo666mj/wgrekey/internal/wg"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wgrekey:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("wgrekey", flag.ContinueOnError)
	listen := fs.String("listen", envOr("WGREKEY_LISTEN", "127.0.0.1:8080"), "HTTP listen address for health and status")
	configPath := fs.String("config", envOr("WGREKEY_CONFIG", "/etc/wgrekey/config.json"), "configuration file")
	shutdownTimeout := fs.Duration("shutdown-timeout", 10*time.Second, "graceful shutdown timeout")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	client, err := wg.New(cfg.Port)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	mgr, err := rotate.New(client, client, cfg.Pairs, cfg.Options, logger)
	if err != nil {
		return err
	}
	listenOn := cfg.Listen
	if len(listenOn) == 0 {
		listenOn = []netip.Addr{{}}
	}
	var exchanges []net.Listener
	for _, addr := range listenOn {
		l, err := wg.Listen(context.Background(), addr, cfg.Port)
		if err != nil {
			return err
		}
		defer func() { _ = l.Close() }()
		exchanges = append(exchanges, l)
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           server.New(logger, version, func() any { return mgr.Status() }).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go mgr.Run(ctx)
	if cfg.Metrics != "" {
		go writeMetrics(ctx, cfg.Metrics, mgr, logger)
	}
	for _, l := range exchanges {
		go serveExchanges(l, mgr)
	}

	errc := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", *listen, "exchange_port", cfg.Port, "pairs", len(cfg.Pairs), "version", version)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// writeMetrics keeps the metrics file current. A monitor can tell a stopped
// daemon from the file's age, so it is rewritten even when nothing changed.
func writeMetrics(ctx context.Context, path string, mgr *rotate.Manager, logger *slog.Logger) {
	opts := mgr.Options()
	info := metrics.Info{Version: version, Started: time.Now(), RotationInterval: opts.RotationInterval, FallbackTimeout: opts.FallbackTimeout}
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	failed := false
	for {
		err := metrics.Write(path, info, mgr.Status())
		if err != nil && !failed {
			logger.Warn("write metrics file", "path", path, "err", err.Error())
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serveExchanges answers exchanges until l is closed. A few at a time is
// plenty: each pair rotates once per interval.
func serveExchanges(l net.Listener, mgr *rotate.Manager) {
	slots := make(chan struct{}, 16)
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Second)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				mgr.HandleConn(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
