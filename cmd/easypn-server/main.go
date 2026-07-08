// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package main contains the EasyPN server.
//
// The server owns the gateway TUN interface, optionally configures forwarding,
// NAT, NAT66, and TCP MSS clamping, then exposes one HTTPS stream endpoint for
// a single active client. The single-client model is deliberate: it keeps
// routing and authority simple while still providing a useful self-hosted VPN.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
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

// logger is process-wide because the server command has one operational
// component. Fields are used for remote address, protocol, and setup state.
var logger = logx.New("server")

// config is the complete server runtime configuration after env and flag
// parsing. Validation and preflight happen before TUN, NAT, or firewall state is
// changed.
type config struct {
	TunName      string
	TunAddr      string
	TunAddr6     string
	MTU          int
	QueueSize    int
	PSK          string
	ListenAddr   string
	CertFile     string
	KeyFile      string
	ClientCAFile string
	OutIface     string
	EnableNAT    bool
	EnableNAT6   bool
	MSSClamp     bool
	ShowVersion  bool
}

// sessionManager enforces EasyPN's one-active-client rule. It also owns the
// downstream packet queue so disconnect cleanup can close and drain queued
// packets without leaking pooled buffers.
type sessionManager struct {
	mu     sync.Mutex
	active chan tunnel.Packet
}

// main keeps process startup linear and auditable: parse, version, validate,
// preflight, then run. logger.Fatal is only called before deferred cleanup is
// needed or after run has returned.
func main() {
	cfg := parseConfig()
	if cfg.ShowVersion {
		fmt.Println(version.String("easypn-server"))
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

// run owns the server lifecycle. It opens the TUN device, applies forwarding
// helpers with registered cleanup, starts the packet reader, and serves TLS
// until a shutdown signal is received.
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
	if cfg.EnableNAT {
		if err := netsetup.SetupNAT(dev.Name, cfg.OutIface, cleanup); err != nil {
			return fmt.Errorf("configure IPv4 NAT: %w", err)
		}
	}
	if cfg.EnableNAT6 {
		if err := netsetup.SetupNAT6(dev.Name, cfg.OutIface, cleanup); err != nil {
			return fmt.Errorf("configure IPv6 NAT: %w", err)
		}
	}
	if cfg.MSSClamp {
		if err := netsetup.SetupMSSClamp(dev.Name, cfg.TunAddr != "", cfg.TunAddr6 != "", cleanup); err != nil {
			return fmt.Errorf("configure MSS clamp: %w", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr := &sessionManager{}
	go tunnel.ReadDeviceFunc(ctx, dev, cfg.MTU, mgr.send, logger.Printf)

	srv, err := newServer(cfg, dev, mgr)
	if err != nil {
		return fmt.Errorf("server config failed: %w", err)
	}
	go shutdownOnSignal(ctx, srv)

	if cfg.ClientCAFile != "" {
		logger.Info("mtls_enabled", logx.F("client_ca", cfg.ClientCAFile))
	}
	logger.Info("server_ready", logx.F("listen", cfg.ListenAddr), logx.F("tun", dev.Name), logx.F("addr", cfg.TunAddr), logx.F("addr6", cfg.TunAddr6), logx.F("mtu", cfg.MTU), logx.F("nat", cfg.EnableNAT), logx.F("nat6", cfg.EnableNAT6), logx.F("mss_clamp", cfg.MSSClamp))
	if err := srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server failed: %w", err)
	}
	logger.Info("server_stopped")
	return nil
}

// parseConfig merges environment variables and flags. Defaults are suitable for
// a self-hosted gateway but can be overridden from systemd env files.
func parseConfig() config {
	cfg := config{
		TunName:      system.Env("EASYPN_TUN", "easypn0"),
		TunAddr:      system.Env("EASYPN_TUN_ADDR", "10.0.0.1/24"),
		TunAddr6:     system.Env("EASYPN_TUN_ADDR6", "fd00:4550::1/64"),
		MTU:          envInt("EASYPN_MTU", protocol.DefaultMTU),
		QueueSize:    envInt("EASYPN_QUEUE", 512),
		PSK:          os.Getenv("EASYPN_PSK"),
		ListenAddr:   system.Env("EASYPN_LISTEN", ":443"),
		CertFile:     system.Env("EASYPN_CERT", "cert.pem"),
		KeyFile:      system.Env("EASYPN_KEY", "key.pem"),
		ClientCAFile: os.Getenv("EASYPN_CLIENT_CA"),
		EnableNAT:    envBool("EASYPN_NAT", true),
		EnableNAT6:   envBool("EASYPN_NAT6", false),
		MSSClamp:     envBool("EASYPN_MSS_CLAMP", true),
	}
	flag.StringVar(&cfg.TunName, "tun", cfg.TunName, "TUN interface name")
	flag.StringVar(&cfg.TunAddr, "tun-addr", cfg.TunAddr, "IPv4 TUN interface address; empty disables IPv4 setup")
	flag.StringVar(&cfg.TunAddr6, "tun-addr6", cfg.TunAddr6, "IPv6 TUN interface address; empty disables IPv6 setup")
	flag.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN MTU and max packet size")
	flag.IntVar(&cfg.QueueSize, "queue", cfg.QueueSize, "packet queue size")
	flag.StringVar(&cfg.PSK, "psk", cfg.PSK, "pre-shared key; prefer EASYPN_PSK")
	flag.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "TLS listen address")
	flag.StringVar(&cfg.CertFile, "cert", cfg.CertFile, "TLS certificate file")
	flag.StringVar(&cfg.KeyFile, "key", cfg.KeyFile, "TLS key file")
	flag.StringVar(&cfg.ClientCAFile, "client-ca", cfg.ClientCAFile, "CA used to verify client certificates; enables mTLS when set")
	flag.StringVar(&cfg.OutIface, "out-iface", cfg.OutIface, "egress interface for NAT; autodetect when empty")
	flag.BoolVar(&cfg.EnableNAT, "nat", cfg.EnableNAT, "configure IPv4 forwarding and NAT")
	flag.BoolVar(&cfg.EnableNAT6, "nat6", cfg.EnableNAT6, "configure IPv6 forwarding and NAT66")
	flag.BoolVar(&cfg.MSSClamp, "mss-clamp", cfg.MSSClamp, "configure TCP MSS clamp-to-PMTU rules for forwarded tunnel traffic")
	flag.BoolVar(&cfg.ShowVersion, "version", false, "print version and build information")
	flag.Parse()
	return cfg
}

// Validate checks pure configuration constraints before any host mutation. It
// rejects weak PSKs, invalid MTU ranges, missing TLS files, and incompatible
// IPv6/NAT combinations.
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
	if c.ListenAddr == "" {
		return fmt.Errorf("missing listen address")
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return fmt.Errorf("missing TLS certificate or key file")
	}
	if c.EnableNAT6 && c.TunAddr6 == "" {
		return fmt.Errorf("-nat6 requires an IPv6 TUN address")
	}
	return nil
}

// Preflight verifies required commands, files, /dev/net/tun, and CAP_NET_ADMIN
// before the server changes sysctls, iptables, or routes.
func (c config) Preflight() error {
	commands := []string{"ip"}
	if c.EnableNAT || c.EnableNAT6 {
		commands = append(commands, "sysctl")
	}
	if c.EnableNAT || (c.MSSClamp && c.TunAddr != "") {
		commands = append(commands, "iptables")
	}
	if c.EnableNAT6 || (c.MSSClamp && c.TunAddr6 != "") {
		commands = append(commands, "ip6tables")
	}
	files := []string{c.CertFile, c.KeyFile}
	if c.ClientCAFile != "" {
		files = append(files, c.ClientCAFile)
	}
	return preflight.Run("server", preflight.Options{
		Commands:     commands,
		Files:        files,
		NeedTun:      true,
		NeedNetAdmin: true,
		PSK:          c.PSK,
	}, func(format string, args ...any) {
		logger.Warn("preflight_warning", logx.F("message", fmt.Sprintf(format, args...)))
	})
}

// envInt reads integer environment overrides while keeping invalid values from
// crashing flag parsing. Validate later checks the accepted range.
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

// envBool reads boolean environment overrides and falls back on malformed input.
// This keeps deployment env files forgiving while preserving explicit defaults.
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

// newServer builds the HTTPS server and registers the small HTTP surface. Only
// /api/v1/stream carries VPN packets; / is a plain readiness hint for humans.
func newServer(cfg config, dev *tun.Device, mgr *sessionManager) (*http.Server, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		handleStream(w, r, cfg, dev, mgr)
	})

	tlsCfg, err := tlsconfig.Server(cfg.ClientCAFile)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsCfg,
	}, nil
}

// shutdownOnSignal converts process cancellation into graceful HTTP shutdown.
// Cleanup of routes and firewall rules happens after ListenAndServeTLS returns.
func shutdownOnSignal(ctx context.Context, srv *http.Server) {
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("shutdown_error", logx.Err(err))
	}
}

// handleIndex gives a tiny plaintext response for manual checks. It is not a
// health endpoint with metrics; it only confirms that the HTTP server is alive.
func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("easypn: ok\n"))
}

// handleStream authenticates one client and binds the HTTP request/response to
// the TUN packet pumps. The server rejects concurrent clients to avoid ambiguous
// routing and shared downstream queues.
func handleStream(w http.ResponseWriter, r *http.Request, cfg config, dev *tun.Device, mgr *sessionManager) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authorized(r.Header.Get("Authorization"), cfg.PSK) {
		logger.Warn("auth_failed", logx.F("remote", r.RemoteAddr))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	down, release, ok := mgr.attach(cfg.QueueSize)
	if !ok {
		logger.Warn("client_rejected", logx.F("remote", r.RemoteAddr), logx.F("reason", "active_client_exists"))
		http.Error(w, "another client is already connected", http.StatusConflict)
		return
	}
	defer release()

	if err := enableFullDuplex(w, r); err != nil {
		logger.Warn("full_duplex_unavailable", logx.Err(err), logx.F("proto", r.Proto))
		http.Error(w, "full-duplex streaming is not supported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	flush(w)

	logger.Info("client_connected", logx.F("remote", r.RemoteAddr), logx.F("proto", r.Proto))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	errCh := make(chan error, 2)
	go func() {
		errCh <- fmt.Errorf("upload: %w", tunnel.ReadFrames(ctx, r.Body, cfg.MTU, dev))
	}()
	go func() {
		errCh <- fmt.Errorf("download: %w", tunnel.WriteFrames(ctx, w, cfg.MTU, down, func() error { flush(w); return nil }))
	}()

	err := <-errCh
	cancel()
	drain(errCh)
	if !tunnel.IsNormalClose(err) {
		logger.Warn("stream_ended", logx.Err(err))
	}
	logger.Info("client_disconnected", logx.F("remote", r.RemoteAddr))
}

// enableFullDuplex enables request-body reads after response writes for HTTP/1.
// HTTP/2 already supports this pattern, so unsupported ResponseController errors
// are tolerated when the request protocol is HTTP/2 or newer.
func enableFullDuplex(w http.ResponseWriter, r *http.Request) error {

	err := http.NewResponseController(w).EnableFullDuplex()
	if err == nil || r.ProtoMajor >= 2 {
		return nil
	}
	return err
}

// authorized verifies the bearer token without direct string comparison. Hashing
// both values to a fixed length keeps the constant-time comparison stable even
// when the supplied header has a different length.
func authorized(header, psk string) bool {
	want := "Bearer " + psk
	gotHash := sha256.Sum256([]byte(header))
	wantHash := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1 && len(header) == len(want)
}

// flush pushes framed packets promptly to the client when the response writer
// supports streaming flushes. Some test writers do not, so absence is tolerated.
func flush(w http.ResponseWriter) {
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

// drain waits briefly for the other stream direction to report its exit after
// cancellation. This keeps shutdown quiet without blocking request handlers.
func drain(ch <-chan error) {
	select {
	case <-ch:
	case <-time.After(time.Second):
	}
}

// attach creates the downstream queue for a newly accepted client. The returned
// release function must be called exactly once to clear active state and free
// any queued packets.
func (m *sessionManager) attach(queueSize int) (<-chan tunnel.Packet, func(), bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil {
		return nil, nil, false
	}
	ch := make(chan tunnel.Packet, queueSize)
	m.active = ch
	return ch, func() { m.detach(ch) }, true
}

// detach removes the active queue only if it still belongs to this session, then
// closes and drains it so pooled packet buffers cannot be stranded.
func (m *sessionManager) detach(ch chan tunnel.Packet) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != ch {
		return
	}
	m.active = nil
	close(ch)
	for pkt := range ch {
		pkt.Release()
	}
}

// send attempts to enqueue one packet for the active client. A false result
// means the caller still owns the packet and must release or drop it.
func (m *sessionManager) send(pkt tunnel.Packet) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.active
	if ch == nil {
		return false
	}
	select {
	case ch <- pkt:
		return true
	default:
		return false
	}
}
