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
	"os"
	"os/signal"
	"sync"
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

	// The netlink library reads NLDEBUG at package init and would print every
	// message, keys included, to stderr. Unsetting it here would be too late.
	if os.Getenv("NLDEBUG") != "" {
		return errors.New("NLDEBUG is set: netlink debugging would log key material; unset it")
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
	listening := map[string]bool{}
	for _, p := range cfg.Pairs {
		if !listening[p.Interface] {
			listening[p.Interface] = true
			go listenExchanges(ctx, p.Interface, cfg.Port, mgr, logger)
		}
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
	info := metrics.Info{Version: version, Started: time.Now(), RotationInterval: opts.RotationInterval, FallbackTimeout: opts.FallbackTimeout, PathDownTimeout: opts.PathDownTimeout}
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

// listenExchanges keeps an exchange listener open on iface until ctx is done.
// A listener stays bound to the device it was opened on, so it is reopened
// when the interface goes away or is recreated (wg-quick down and up).
func listenExchanges(ctx context.Context, iface string, port uint16, mgr *rotate.Manager, logger *slog.Logger) {
	const recheck = 5 * time.Second
	wait := func() {
		select {
		case <-ctx.Done():
		case <-time.After(recheck):
		}
	}
	warned := false
	for ctx.Err() == nil {
		ifi, err := net.InterfaceByName(iface)
		var l net.Listener
		if err == nil {
			l, err = wg.Listen(ctx, iface, port)
		}
		if err != nil {
			if !warned {
				logger.Warn("exchange listener not open", "interface", iface, "err", err.Error())
				warned = true
			}
			wait()
			continue
		}
		if warned {
			logger.Info("exchange listener open", "interface", iface)
			warned = false
		}
		served := make(chan struct{})
		go func() {
			defer func() { _ = l.Close() }()
			for {
				select {
				case <-ctx.Done():
					return
				case <-served:
					return
				case <-time.After(recheck):
				}
				if cur, err := net.InterfaceByName(iface); err != nil || cur.Index != ifi.Index {
					return
				}
			}
		}()
		serveExchanges(l, iface, mgr)
		close(served)
	}
}

// Each pair rotates once per interval, so a few connections at a time is
// plenty. The per-source limit keeps one peer from taking every slot.
const (
	maxExchanges          = 16
	maxExchangesPerSource = 2
)

// admission counts the exchanges in progress on one listener.
type admission struct {
	mu       sync.Mutex
	total    int
	bySource map[string]int
}

func (a *admission) enter(source string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total >= maxExchanges || a.bySource[source] >= maxExchangesPerSource {
		return false
	}
	if a.bySource == nil {
		a.bySource = map[string]int{}
	}
	a.total++
	a.bySource[source]++
	return true
}

func (a *admission) leave(source string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total--
	if a.bySource[source]--; a.bySource[source] == 0 {
		delete(a.bySource, source)
	}
}

// serveExchanges answers exchanges that arrive on iface until l is closed.
func serveExchanges(l net.Listener, iface string, mgr *rotate.Manager) {
	var adm admission
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Second)
			continue
		}
		source, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if !adm.enter(source) {
			_ = conn.Close()
			continue
		}
		go func() {
			defer adm.leave(source)
			mgr.HandleConn(iface, conn)
		}()
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
