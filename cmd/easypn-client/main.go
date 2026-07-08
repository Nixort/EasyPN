// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package main contains the EasyPN client.
//
// The client owns the local TUN interface, optionally installs full-tunnel
// routes and DNS leak protection, then streams raw IP packets to the server
// over a single authenticated HTTPS connection. The file keeps process-level
// behavior here and delegates system mutation, TLS, framing, and packet pumping
// to small internal packages so startup and cleanup remain easy to audit.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"easypn/internal/logx"
	"easypn/internal/netsetup"
	"easypn/internal/preflight"
	"easypn/internal/protocol"
	"easypn/internal/system"
	"easypn/internal/tlsconfig"
	"easypn/internal/tun"
	"easypn/internal/tunnel"
	"easypn/internal/version"
)

// streamPath is the only HTTP endpoint that carries framed TUN packets.
// Keeping it constant on both sides prevents accidental route drift between
// client and server releases.
const streamPath = "/api/v1/stream"

// logger is process-wide because the client is a small command with one
// component. Structured fields keep concurrent goroutines readable.
var logger = logx.New("client")

// config is the complete client runtime configuration after env and flag
// parsing. Values are validated before any TUN, route, or DNS state is changed.
type config struct {
	TunName      string
	TunAddr      string
	TunAddr6     string
	ServerURL    string
	ServerHost   string
	PSK          string
	CAFile       string
	CertFile     string
	KeyFile      string
	DNS          string
	DNS6         string
	MTU          int
	QueueSize    int
	RouteAll     bool
	Insecure     bool
	ProxyFromEnv bool
	ShowVersion  bool
}

// main performs the startup sequence in the safest order: parse, optionally
// print version, validate pure values, run host preflight checks, then mutate
// system state only inside run.
func main() {
	cfg := parseConfig()
	if cfg.ShowVersion {
		fmt.Println(version.String("easypn-client"))
		return
	}
	if err := cfg.Validate(); err != nil {
		logger.Fatal(err)
	}
	if err := cfg.Preflight(); err != nil {
		logger.Fatal(err)
	}
	if err := run(cfg); err != nil {
		logger.Fatal(err)
	}
}

// run owns the client lifecycle. It opens and configures the TUN interface,
// registers cleanup for every network change, starts the TUN reader, and then
// maintains the authenticated stream until the process receives a signal.
func run(cfg config) error {
	cleanup := &netsetup.Cleanup{}

	dev, err := tun.Open(cfg.TunName)
	if err != nil {
		return fmt.Errorf("open TUN: %w", err)
	}
	defer dev.Close()
	defer cleanup.Run(logger.Printf)

	if err := netsetup.ConfigureTUN(netsetup.Interface{Name: dev.Name, CIDR: cfg.TunAddr, CIDR6: cfg.TunAddr6, MTU: cfg.MTU}); err != nil {
		return fmt.Errorf("configure TUN: %w", err)
	}
	if servers := cfg.DNSServers(); len(servers) > 0 {
		if err := netsetup.ConfigureResolvedDNS(dev.Name, servers, cleanup); err != nil {
			return fmt.Errorf("configure DNS leak protection: %w", err)
		}
		logger.Info("dns_configured", logx.F("tun", dev.Name), logx.F("servers", strings.Join(servers, ",")))
	}
	if cfg.RouteAll {
		if cfg.TunAddr != "" {
			if err := netsetup.AddServerBypassRoutes(cfg.ServerHost, cleanup); err != nil {
				return fmt.Errorf("configure IPv4 server bypass route: %w", err)
			}
			if err := netsetup.RouteAllIPv4(dev.Name, cleanup); err != nil {
				return fmt.Errorf("configure IPv4 default tunnel routes: %w", err)
			}
		}
		if cfg.TunAddr6 != "" {
			if err := netsetup.AddServerBypassRoutesIPv6(cfg.ServerHost, cleanup); err != nil {
				return fmt.Errorf("configure IPv6 server bypass route: %w", err)
			}
			if err := netsetup.RouteAllIPv6(dev.Name, cleanup); err != nil {
				return fmt.Errorf("configure IPv6 default tunnel routes: %w", err)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	packets := make(chan tunnel.Packet, cfg.QueueSize)
	go tunnel.ReadDevice(ctx, dev, cfg.MTU, packets, logger.Printf)

	logger.Info("client_ready", logx.F("tun", dev.Name), logx.F("addr", cfg.TunAddr), logx.F("addr6", cfg.TunAddr6), logx.F("mtu", cfg.MTU), logx.F("server", cfg.ServerURL), logx.F("route_all", cfg.RouteAll))
	if err := runClient(ctx, cfg, dev, packets); err != nil {
		return err
	}
	logger.Info("client_stopped")
	return nil
}

// parseConfig merges environment defaults with CLI flags. Environment support
// makes systemd deployment simple, while flags keep local testing convenient.
func parseConfig() config {
	cfg := config{
		TunName:      system.Env("EASYPN_TUN", "easypn0"),
		TunAddr:      system.Env("EASYPN_TUN_ADDR", "10.0.0.2/24"),
		TunAddr6:     system.Env("EASYPN_TUN_ADDR6", "fd00:4550::2/64"),
		ServerURL:    system.Env("EASYPN_SERVER", "https://vpn.example.com"+streamPath),
		PSK:          os.Getenv("EASYPN_PSK"),
		CAFile:       os.Getenv("EASYPN_CA"),
		CertFile:     os.Getenv("EASYPN_CLIENT_CERT"),
		KeyFile:      os.Getenv("EASYPN_CLIENT_KEY"),
		DNS:          os.Getenv("EASYPN_DNS"),
		DNS6:         os.Getenv("EASYPN_DNS6"),
		MTU:          envInt("EASYPN_MTU", protocol.DefaultMTU),
		QueueSize:    envInt("EASYPN_QUEUE", 512),
		ProxyFromEnv: envBool("EASYPN_PROXY_FROM_ENV", false),
	}
	flag.StringVar(&cfg.TunName, "tun", cfg.TunName, "TUN interface name")
	flag.StringVar(&cfg.TunAddr, "tun-addr", cfg.TunAddr, "IPv4 TUN interface address; empty disables IPv4 setup")
	flag.StringVar(&cfg.TunAddr6, "tun-addr6", cfg.TunAddr6, "IPv6 TUN interface address; empty disables IPv6 setup")
	flag.StringVar(&cfg.ServerURL, "server", cfg.ServerURL, "server host or full stream URL")
	flag.StringVar(&cfg.ServerHost, "server-host", cfg.ServerHost, "TLS ServerName override")
	flag.StringVar(&cfg.PSK, "psk", cfg.PSK, "pre-shared key; prefer EASYPN_PSK")
	flag.StringVar(&cfg.CAFile, "ca", cfg.CAFile, "CA certificate for the server certificate; optional")
	flag.StringVar(&cfg.CertFile, "cert", cfg.CertFile, "client certificate for mTLS; optional")
	flag.StringVar(&cfg.KeyFile, "key", cfg.KeyFile, "client key for mTLS; optional")
	flag.StringVar(&cfg.DNS, "dns", cfg.DNS, "comma-separated IPv4 DNS servers for systemd-resolved leak protection; requires -route-all")
	flag.StringVar(&cfg.DNS6, "dns6", cfg.DNS6, "comma-separated IPv6 DNS servers for systemd-resolved leak protection; requires -route-all")
	flag.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN MTU and max packet size")
	flag.IntVar(&cfg.QueueSize, "queue", cfg.QueueSize, "packet queue size")
	flag.BoolVar(&cfg.RouteAll, "route-all", false, "route all IPv4 and IPv6 traffic through the tunnel")
	flag.BoolVar(&cfg.Insecure, "insecure-skip-verify", false, "disable TLS certificate verification; testing only")
	flag.BoolVar(&cfg.ProxyFromEnv, "proxy-from-env", cfg.ProxyFromEnv, "use HTTP_PROXY/HTTPS_PROXY environment variables for the control connection")
	flag.BoolVar(&cfg.ShowVersion, "version", false, "print version and build information")
	flag.Parse()

	cfg.ServerURL, cfg.ServerHost = normalizeServer(cfg.ServerURL, cfg.ServerHost)
	return cfg
}

// Validate checks only deterministic configuration rules. It intentionally does
// not touch the host, DNS, or filesystem so callers can fail before side effects.
func (c config) Validate() error {
	if c.PSK == "" {
		return fmt.Errorf("missing PSK: set -psk or EASYPN_PSK")
	}
	if c.TunName == "" {
		return fmt.Errorf("missing TUN name")
	}
	if c.TunAddr == "" && c.TunAddr6 == "" {
		return fmt.Errorf("missing TUN address: set -tun-addr, -tun-addr6, or both")
	}
	if c.MTU < 576 || c.MTU > protocol.MaxPacketSize {
		return fmt.Errorf("invalid MTU %d: use 576..%d", c.MTU, protocol.MaxPacketSize)
	}
	if c.TunAddr6 != "" && c.MTU < 1280 {
		return fmt.Errorf("invalid IPv6 MTU %d: IPv6 requires at least 1280", c.MTU)
	}
	if c.QueueSize <= 0 || c.QueueSize > 65536 {
		return fmt.Errorf("invalid queue size %d: use 1..65536", c.QueueSize)
	}
	if len(c.PSK) < 32 {
		return fmt.Errorf("weak PSK: use at least 32 random characters")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return fmt.Errorf("client certificate and key must be set together")
	}
	if c.Insecure && c.CAFile != "" {
		return fmt.Errorf("use either -ca or -insecure-skip-verify, not both")
	}
	if len(c.DNSServers()) > 0 && !c.RouteAll {
		return fmt.Errorf("-dns and -dns6 require -route-all to prevent DNS leaks")
	}
	if err := validateDNS(c.DNSServers()); err != nil {
		return err
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("invalid server %q: use https://host%s", c.ServerURL, streamPath)
	}
	return nil
}

// Preflight checks host dependencies after config validation and before network
// mutation. This catches missing commands, certificates, /dev/net/tun, and
// capabilities before routes or DNS are changed.
func (c config) Preflight() error {
	commands := []string{"ip"}
	if len(c.DNSServers()) > 0 {
		commands = append(commands, "resolvectl")
	}
	files := []string{}
	if c.CAFile != "" {
		files = append(files, c.CAFile)
	}
	if c.CertFile != "" {
		files = append(files, c.CertFile, c.KeyFile)
	}
	return preflight.Run("client", preflight.Options{
		Commands:     commands,
		Files:        files,
		NeedTun:      true,
		NeedNetAdmin: true,
		PSK:          c.PSK,
		InsecureTLS:  c.Insecure,
	}, func(format string, args ...any) {
		logger.Warn("preflight_warning", logx.F("message", fmt.Sprintf(format, args...)))
	})
}

// DNSServers joins IPv4 and IPv6 DNS lists into one systemd-resolved update.
// The caller validates that DNS leak protection is used only with route-all.
func (c config) DNSServers() []string {
	return parseList(c.DNS + "," + c.DNS6)
}

// validateDNS accepts only literal IP addresses. Hostnames are rejected because
// resolving DNS servers before leak protection can itself leak DNS queries.
func validateDNS(servers []string) error {
	for _, server := range servers {
		if net.ParseIP(server) == nil {
			return fmt.Errorf("invalid DNS server %q: use an IPv4 or IPv6 address", server)
		}
	}
	return nil
}

// parseList splits comma-separated environment or flag values and removes empty
// entries so repeated commas do not create invalid configuration items.
func parseList(value string) []string {
	items := strings.Split(value, ",")
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// normalizeServer accepts either a bare host or a full URL. Bare hosts are
// upgraded to HTTPS and empty paths are pointed at the stream endpoint.
func normalizeServer(raw, serverHost string) (string, string) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw, serverHost
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = streamPath
	}
	if serverHost == "" {
		serverHost = u.Hostname()
	}
	return u.String(), serverHost
}

// envInt reads an integer environment override. Invalid values fall back to the
// compiled default; Validate later enforces the accepted range.
func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return n
}

// envBool reads a boolean environment override with the same forgiving behavior
// as envInt, keeping startup deterministic even with malformed env files.
func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	b, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return b
}

// runClient owns the reconnect loop. The TUN reader keeps feeding packets into
// a bounded channel while each stream attempt either succeeds until shutdown or
// fails and backs off before retrying.
func runClient(ctx context.Context, cfg config, dev *tun.Device, packets <-chan tunnel.Packet) error {
	transport, err := newTransport(cfg)
	if err != nil {
		return fmt.Errorf("client TLS config: %w", err)
	}
	client := &http.Client{Transport: transport}
	defer client.CloseIdleConnections()

	backoff := time.Second
	for ctx.Err() == nil {
		err := connectAndStream(ctx, cfg, client, dev, packets)
		if err == nil || errors.Is(err, context.Canceled) {
			return nil
		}
		logger.Warn("tunnel_closed", logx.Err(err), logx.F("reconnect_in", backoff))
		select {
		case <-time.After(backoff):
			if backoff < 30*time.Second {
				backoff *= 2
			}
		case <-ctx.Done():
			return nil
		}
	}
	return nil
}

// newTransport creates the HTTPS transport used by the tunnel. Proxy use stays
// disabled unless explicitly requested because an implicit proxy can expose or
// break a VPN control connection.
func newTransport(cfg config) (*http.Transport, error) {
	tlsCfg, err := tlsconfig.Client(cfg.ServerHost, cfg.CAFile, cfg.CertFile, cfg.KeyFile, cfg.Insecure)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   tlsCfg,
	}
	if cfg.ProxyFromEnv {
		transport.Proxy = http.ProxyFromEnvironment
	}
	return transport, nil
}

// connectAndStream opens one full-duplex HTTP request. The request body carries
// client-to-server packets through an io.Pipe, while the response body carries
// server-to-client packets back into the TUN device.
func connectAndStream(parent context.Context, cfg config, client *http.Client, dev *tun.Device, packets <-chan tunnel.Packet) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	pr, pw := io.Pipe()
	defer pr.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ServerURL, pr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.PSK)
	req.Header.Set("Content-Type", "application/octet-stream")

	errCh := make(chan error, 2)
	go func() {
		err := tunnel.WriteFrames(ctx, pw, cfg.MTU, packets, nil)
		_ = pw.CloseWithError(err)
		errCh <- fmt.Errorf("upload: %w", err)
	}()

	resp, err := client.Do(req)
	if err != nil {
		cancel()
		_ = pw.CloseWithError(err)
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		cancel()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("handshake failed: %s %s", resp.Status, strings.TrimSpace(string(body)))
	}
	logger.Info("tunnel_established")

	go func() {
		errCh <- fmt.Errorf("download: %w", tunnel.ReadFrames(ctx, resp.Body, cfg.MTU, dev))
	}()

	err = <-errCh
	cancel()
	_ = pw.CloseWithError(err)
	_ = resp.Body.Close()
	drain(errCh)
	return err
}

// drain gives the losing stream goroutine a short window to exit. This avoids
// leaving noisy goroutines behind when one direction closes first.
func drain(ch <-chan error) {
	select {
	case <-ch:
	case <-time.After(time.Second):
	}
}
