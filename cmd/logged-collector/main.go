// Command logged-collector is the on-site forwarder (Docker or LXC).
//
//	logged-collector -config /etc/logged/collector.yaml
//	LOGGED_URL=https://logged.example.com LOGGED_TOKEN=lgc_… logged-collector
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
	"syscall"
	"time"

	"github.com/bhd-cap/logged/internal/collector"
)

var version = "1.0.0-dev"

func main() {
	cfgPath := flag.String("config", envOr("LOGGED_CONFIG", "/etc/logged/collector.yaml"), "config file")
	check := flag.Bool("check", false, "validate configuration and exit")
	showVersion := flag.Bool("version", false, "print version")
	healthcheck := flag.Bool("healthcheck", false, "probe the local health endpoint and exit 0/1 (container health checks)")
	flag.Parse()
	if *showVersion {
		fmt.Println("logged-collector", version)
		return
	}
	if *healthcheck {
		addr := envOr("LOGGED_HEALTH_LISTEN", "127.0.0.1:9601")
		if cfg, err := collector.LoadConfig(*cfgPath); err == nil && cfg.Health.Listen != "" {
			addr = cfg.Health.Listen
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			os.Exit(1)
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		resp, err := (&http.Client{Timeout: 4 * time.Second}).Get("http://" + net.JoinHostPort(host, port) + "/healthz")
		if err != nil {
			os.Exit(1)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	collector.Version = version
	level := slog.LevelInfo
	if os.Getenv("LOGGED_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
	if !*check {
		// A self-update on trial counts its starts here, before anything
		// (configuration included) can fail, and rolls back after too many.
		if err := collector.BootCheck(version); errors.Is(err, collector.ErrRestart) {
			os.Exit(collector.RestartExitCode)
		} else if err != nil {
			slog.Error("self-update boot check", "err", err)
		}
	}
	cfg, err := collector.LoadConfig(*cfgPath)
	if err != nil {
		slog.Error("invalid configuration", "err", err)
		os.Exit(2)
	}
	if *check {
		fmt.Println("configuration OK:", len(cfg.Inputs), "inputs")
		return
	}
	c, err := collector.New(cfg)
	if err != nil {
		slog.Error("startup failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := c.Run(ctx); err != nil {
		if errors.Is(err, collector.ErrRestart) {
			slog.Info("collector stopped for a self-update restart")
			os.Exit(collector.RestartExitCode)
		}
		slog.Error("collector stopped", "err", err)
		os.Exit(1)
	}
	slog.Info("collector stopped cleanly")
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
