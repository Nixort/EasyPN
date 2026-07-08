// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux && integration

// Package integration runs EasyPN in Linux network namespaces.
//
// These tests build fresh binaries, create isolated client/server namespaces,
// connect them with a veth pair, generate a temporary PKI, and verify real TUN,
// IPv4, IPv6, mTLS, PSK rejection, route cleanup, NAT cleanup, and MSS cleanup
// behavior. They require Linux, root or CAP_NET_ADMIN, and /dev/net/tun.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Namespace addresses are intentionally documentation/test ranges. They never
// leave the isolated veth pair created for each test.
const (
	serverVethIPv4 = "192.0.2.1"
	clientVethIPv4 = "192.0.2.2"
	serverVethIPv6 = "2001:db8:4550::1"
	clientVethIPv6 = "2001:db8:4550::2"

	serverTunIPv4 = "10.77.0.1"
	clientTunIPv4 = "10.77.0.2"
	serverTunIPv6 = "fd00:4550:77::1"
	clientTunIPv6 = "fd00:4550:77::2"
)

// testEnv records the namespace and veth names that a test owns and must clean
// up. Names include random suffixes to avoid collisions across concurrent runs.
type testEnv struct {
	serverNS string
	clientNS string
	serverIf string
	clientIf string
}

// proc wraps a child EasyPN process and the log file used to diagnose failures.
type proc struct {
	name string
	cmd  *exec.Cmd
	log  string
}

// TestTunnelIPv4IPv6WithMTLS proves that a real client and server can move IPv4
// and IPv6 ICMP packets through TUN over an mTLS-protected stream.
func TestTunnelIPv4IPv6WithMTLS(t *testing.T) {
	requireIntegrationHost(t)

	root := repoRoot(t)
	binDir := t.TempDir()
	serverBin := buildBinary(t, root, binDir, "easypn-server", "./cmd/easypn-server")
	clientBin := buildBinary(t, root, binDir, "easypn-client", "./cmd/easypn-client")
	certs := makeTestPKI(t, t.TempDir())

	env := setupNamespaces(t)
	server := startEasyPNServer(t, env, serverBin, certs, false, false, false)
	defer server.stop(t)
	client := startEasyPNClient(t, env, clientBin, certs, false, "integration-test-secret-32-bytes-ok")
	defer client.stop(t)

	eventually(t, 20*time.Second, func() error {
		return runNetNS(env.clientNS, "ping", "-4", "-c", "1", "-W", "1", serverTunIPv4)
	})
	eventually(t, 20*time.Second, func() error {
		return runNetNS(env.clientNS, "ping", "-6", "-c", "1", "-W", "1", serverTunIPv6)
	})
}

// TestWrongPSKRejectedWithMTLS ensures mTLS alone is not enough: the server still
// rejects stream attempts with the wrong bearer PSK.
func TestWrongPSKRejectedWithMTLS(t *testing.T) {
	requireIntegrationHost(t)

	root := repoRoot(t)
	binDir := t.TempDir()
	serverBin := buildBinary(t, root, binDir, "easypn-server", "./cmd/easypn-server")
	probeBin := buildHTTPProbe(t, root, binDir)
	certs := makeTestPKI(t, t.TempDir())

	env := setupNamespaces(t)
	server := startEasyPNServer(t, env, serverBin, certs, false, false, false)
	defer server.stop(t)

	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.clientNS, probeBin,
			"https://"+serverVethIPv4+":8443/api/v1/stream",
			serverVethIPv4,
			certs.ca,
			certs.clientCert,
			certs.clientKey,
			"wrong-secret-32-bytes-bad-value",
			"401",
		)
	})
}

// TestClientRouteAllCleanup verifies that route-all prefixes are installed while
// the client runs and removed after the client exits.
func TestClientRouteAllCleanup(t *testing.T) {
	requireIntegrationHost(t)

	root := repoRoot(t)
	binDir := t.TempDir()
	serverBin := buildBinary(t, root, binDir, "easypn-server", "./cmd/easypn-server")
	clientBin := buildBinary(t, root, binDir, "easypn-client", "./cmd/easypn-client")
	certs := makeTestPKI(t, t.TempDir())

	env := setupNamespaces(t)
	server := startEasyPNServer(t, env, serverBin, certs, false, false, false)
	defer server.stop(t)
	client := startEasyPNClient(t, env, clientBin, certs, true, "integration-test-secret-32-bytes-ok")

	eventually(t, 20*time.Second, func() error {
		return runNetNS(env.clientNS, "ping", "-4", "-c", "1", "-W", "1", serverTunIPv4)
	})
	eventually(t, 20*time.Second, func() error {
		if err := runNetNS(env.clientNS, "ip", "route", "show", "0.0.0.0/1"); err != nil {
			return err
		}
		return runNetNS(env.clientNS, "ip", "-6", "route", "show", "::/1")
	})

	client.stop(t)

	if routeExists(t, env.clientNS, false, "0.0.0.0/1") {
		t.Fatalf("client cleanup left IPv4 route-all prefix 0.0.0.0/1")
	}
	if routeExists(t, env.clientNS, false, "128.0.0.0/1") {
		t.Fatalf("client cleanup left IPv4 route-all prefix 128.0.0.0/1")
	}
	if routeExists(t, env.clientNS, true, "::/1") {
		t.Fatalf("client cleanup left IPv6 route-all prefix ::/1")
	}
	if routeExists(t, env.clientNS, true, "8000::/1") {
		t.Fatalf("client cleanup left IPv6 route-all prefix 8000::/1")
	}
}

// TestServerNATCleanup verifies that NAT, NAT66, and MSS clamp rules created by
// the server are removed on shutdown.
func TestServerNATCleanup(t *testing.T) {
	requireIntegrationHost(t)
	requireCommand(t, "iptables")
	requireCommand(t, "ip6tables")

	root := repoRoot(t)
	binDir := t.TempDir()
	serverBin := buildBinary(t, root, binDir, "easypn-server", "./cmd/easypn-server")
	certs := makeTestPKI(t, t.TempDir())

	env := setupNamespaces(t)
	if err := runNetNS(env.serverNS, "iptables", "-t", "nat", "-L"); err != nil {
		t.Skipf("iptables nat is not usable in network namespace: %v", err)
	}
	if err := runNetNS(env.serverNS, "ip6tables", "-t", "nat", "-L"); err != nil {
		t.Skipf("ip6tables nat is not usable in network namespace: %v", err)
	}
	if err := runNetNS(env.serverNS, "iptables", "-t", "mangle", "-L"); err != nil {
		t.Skipf("iptables mangle is not usable in network namespace: %v", err)
	}
	if err := runNetNS(env.serverNS, "ip6tables", "-t", "mangle", "-L"); err != nil {
		t.Skipf("ip6tables mangle is not usable in network namespace: %v", err)
	}
	server := startEasyPNServer(t, env, serverBin, certs, true, true, true)

	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.serverNS, "iptables", "-t", "nat", "-C", "POSTROUTING", "-o", env.serverIf, "-j", "MASQUERADE")
	})
	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.serverNS, "ip6tables", "-t", "nat", "-C", "POSTROUTING", "-o", env.serverIf, "-j", "MASQUERADE")
	})
	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.serverNS, "iptables", "-t", "mangle", "-C", "FORWARD", "-i", "eps0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
	})
	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.serverNS, "ip6tables", "-t", "mangle", "-C", "FORWARD", "-i", "eps0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
	})

	server.stop(t)

	if tableRuleExists(t, env.serverNS, "iptables", "nat", "POSTROUTING", "-o", env.serverIf, "-j", "MASQUERADE") {
		t.Fatalf("server cleanup left IPv4 MASQUERADE rule")
	}
	if tableRuleExists(t, env.serverNS, "ip6tables", "nat", "POSTROUTING", "-o", env.serverIf, "-j", "MASQUERADE") {
		t.Fatalf("server cleanup left IPv6 MASQUERADE rule")
	}
	if tableRuleExists(t, env.serverNS, "iptables", "mangle", "FORWARD", "-i", "eps0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu") {
		t.Fatalf("server cleanup left IPv4 MSS clamp rule")
	}
	if tableRuleExists(t, env.serverNS, "ip6tables", "mangle", "FORWARD", "-i", "eps0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu") {
		t.Fatalf("server cleanup left IPv6 MSS clamp rule")
	}
}

// buildHTTPProbe compiles the tiny status-check helper used for wrong-PSK tests.
func buildHTTPProbe(t *testing.T, root, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "easypn-http-probe")
	cmd := exec.Command("go", "build", "-tags=integration", "-o", bin, "./test/integration/probe")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build HTTP probe: %v\n%s", err, out)
	}
	return bin
}

// requireIntegrationHost skips tests when the host cannot create network
// namespaces or does not expose /dev/net/tun.
func requireIntegrationHost(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration tests require root or CAP_NET_ADMIN")
	}
	requireCommand(t, "ip")
	requireCommand(t, "ping")
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("/dev/net/tun is not available: %v", err)
	}
	probe := fmt.Sprintf("easypn-probe-%d", os.Getpid())
	cmd := exec.Command("ip", "netns", "add", probe)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("cannot create network namespaces: %v: %s", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("ip", "netns", "delete", probe).Run()
}

// requireCommand skips the current test when a required Linux tool is missing.
func requireCommand(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s is not installed", name)
	}
}

// repoRoot walks upward from the test working directory until it finds go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		next := filepath.Dir(dir)
		if next == dir {
			t.Fatal("could not find repository root")
		}
		dir = next
	}
}

// buildBinary compiles the current source tree so integration tests never depend
// on stale binaries in ./bin.
func buildBinary(t *testing.T, root, binDir, name, pkg string) string {
	t.Helper()
	out := filepath.Join(binDir, name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = root
	buf, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, buf)
	}
	return out
}

// setupNamespaces creates isolated client/server namespaces and a veth pair with
// IPv4 and IPv6 transport addresses.
func setupNamespaces(t *testing.T) testEnv {
	t.Helper()
	suffix := fmt.Sprintf("%09d", time.Now().UnixNano()%1_000_000_000)
	env := testEnv{
		serverNS: "easypn-s-" + suffix,
		clientNS: "easypn-c-" + suffix,
		serverIf: "eps" + suffix[:5],
		clientIf: "epc" + suffix[:5],
	}

	runHost(t, "ip", "netns", "add", env.serverNS)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "delete", env.serverNS).Run() })
	runHost(t, "ip", "netns", "add", env.clientNS)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "delete", env.clientNS).Run() })

	runHost(t, "ip", "link", "add", env.serverIf, "type", "veth", "peer", "name", env.clientIf)
	runHost(t, "ip", "link", "set", env.serverIf, "netns", env.serverNS)
	runHost(t, "ip", "link", "set", env.clientIf, "netns", env.clientNS)

	runNetNST(t, env.serverNS, "ip", "link", "set", "lo", "up")
	runNetNST(t, env.clientNS, "ip", "link", "set", "lo", "up")
	runNetNST(t, env.serverNS, "ip", "addr", "add", serverVethIPv4+"/24", "dev", env.serverIf)
	runNetNST(t, env.clientNS, "ip", "addr", "add", clientVethIPv4+"/24", "dev", env.clientIf)
	runNetNST(t, env.serverNS, "ip", "-6", "addr", "add", serverVethIPv6+"/64", "dev", env.serverIf)
	runNetNST(t, env.clientNS, "ip", "-6", "addr", "add", clientVethIPv6+"/64", "dev", env.clientIf)
	runNetNST(t, env.serverNS, "ip", "link", "set", env.serverIf, "up")
	runNetNST(t, env.clientNS, "ip", "link", "set", env.clientIf, "up")

	runNetNST(t, env.clientNS, "ip", "route", "add", "default", "via", serverVethIPv4, "dev", env.clientIf)
	runNetNST(t, env.clientNS, "ip", "-6", "route", "add", "default", "via", serverVethIPv6, "dev", env.clientIf)

	return env
}

// startEasyPNServer launches the server inside the server namespace with test PKI
// and deterministic TUN addresses.
func startEasyPNServer(t *testing.T, env testEnv, bin string, certs testCerts, nat, nat6, mssClamp bool) *proc {
	t.Helper()
	args := []string{
		"netns", "exec", env.serverNS, bin,
		"-listen", serverVethIPv4 + ":8443",
		"-tun", "eps0",
		"-tun-addr", serverTunIPv4 + "/24",
		"-tun-addr6", serverTunIPv6 + "/64",
		"-cert", certs.serverCert,
		"-key", certs.serverKey,
		"-client-ca", certs.ca,
		"-nat=" + fmt.Sprint(nat),
		"-nat6=" + fmt.Sprint(nat6),
		"-mss-clamp=" + fmt.Sprint(mssClamp),
		"-out-iface", env.serverIf,
	}
	p := startProc(t, "server", "ip", args, []string{"EASYPN_PSK=integration-test-secret-32-bytes-ok"})
	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.serverNS, "ip", "addr", "show", "dev", "eps0")
	})
	return p
}

// startEasyPNClient launches the client inside the client namespace and points it
// at the server veth address.
func startEasyPNClient(t *testing.T, env testEnv, bin string, certs testCerts, routeAll bool, psk string) *proc {
	t.Helper()
	args := []string{
		"netns", "exec", env.clientNS, bin,
		"-server", "https://" + serverVethIPv4 + ":8443/api/v1/stream",
		"-server-host", serverVethIPv4,
		"-tun", "epc0",
		"-tun-addr", clientTunIPv4 + "/24",
		"-tun-addr6", clientTunIPv6 + "/64",
		"-ca", certs.ca,
		"-cert", certs.clientCert,
		"-key", certs.clientKey,
		"-route-all=" + fmt.Sprint(routeAll),
	}
	p := startProc(t, "client", "ip", args, []string{"EASYPN_PSK=" + psk})
	eventually(t, 15*time.Second, func() error {
		return runNetNS(env.clientNS, "ip", "addr", "show", "dev", "epc0")
	})
	return p
}

// startProc starts a child process, captures logs to a file, and registers panic
// diagnostics plus cleanup with the test.
func startProc(t *testing.T, name, binary string, args []string, env []string) *proc {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), name+".log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start %s: %v", name, err)
	}
	p := &proc{name: name, cmd: cmd, log: logPath}
	t.Cleanup(func() {
		p.stop(t)
		if t.Failed() {
			p.dumpLog(t)
		}
	})
	go func() {
		_ = cmd.Wait()
		_ = logFile.Close()
	}()
	return p
}

// stop asks the child process to exit with SIGTERM, waits briefly, then kills it
// if necessary so namespaces can be deleted.
func (p *proc) stop(t *testing.T) {
	t.Helper()
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	if p.cmd.ProcessState != nil && p.cmd.ProcessState.Exited() {
		return
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p.cmd.ProcessState != nil && p.cmd.ProcessState.Exited() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	if data, err := os.ReadFile(p.log); err == nil {
		t.Logf("%s log after forced kill:\n%s", p.name, data)
	}
}

// dumpLog prints captured process logs when a test fails.
func (p *proc) dumpLog(t *testing.T) {
	t.Helper()
	if p == nil || p.log == "" {
		return
	}
	if data, err := os.ReadFile(p.log); err == nil && len(data) > 0 {
		t.Logf("%s log:\n%s", p.name, data)
	}
}

// eventually retries a condition until it succeeds or the timeout expires. It is
// used for async startup, route installation, and packet flow checks.
func eventually(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var last error
	for ctx.Err() == nil {
		if err := fn(); err == nil {
			return
		} else {
			last = err
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s: %v", timeout, last)
}

// runHost executes a host-level command and fails the test with command output.
func runHost(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

// runNetNST executes a namespace command and fails the test on error.
func runNetNST(t *testing.T, ns, name string, args ...string) {
	t.Helper()
	if err := runNetNS(ns, name, args...); err != nil {
		t.Fatal(err)
	}
}

// runNetNS executes a command inside a namespace and returns a detailed error.
func runNetNS(ns, name string, args ...string) error {
	cmdArgs := append([]string{"netns", "exec", ns, name}, args...)
	out, err := exec.Command("ip", cmdArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(cmdArgs, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// outputNetNS returns command output from inside a namespace.
func outputNetNS(ns, name string, args ...string) (string, error) {
	cmdArgs := append([]string{"netns", "exec", ns, name}, args...)
	out, err := exec.Command("ip", cmdArgs...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %s: %w: %s", strings.Join(cmdArgs, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// routeExists reports whether a route destination is present after cleanup.
func routeExists(t *testing.T, ns string, ipv6 bool, dest string) bool {
	t.Helper()
	args := []string{"route", "show", dest}
	if ipv6 {
		args = append([]string{"-6"}, args...)
	}
	out, err := outputNetNS(ns, "ip", args...)
	if err != nil {
		t.Fatalf("route check failed: %v", err)
	}
	return strings.TrimSpace(out) != ""
}

// tableRuleExists checks whether a specific iptables/ip6tables rule remains.
func tableRuleExists(t *testing.T, ns, binary, table string, rule ...string) bool {
	t.Helper()
	args := []string{"-t", table, "-C"}
	args = append(args, rule...)
	return runNetNS(ns, binary, args...) == nil
}

// testCerts stores paths to the temporary PKI used by integration processes.
type testCerts struct {
	ca         string
	serverCert string
	serverKey  string
	clientCert string
	clientKey  string
}

// makeTestPKI creates a short-lived CA, server certificate, and client
// certificate entirely in Go to avoid depending on openssl for tests.
func makeTestPKI(t *testing.T, dir string) testCerts {
	t.Helper()
	caKey := mustRSAKey(t)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "EasyPN Integration CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	serverKey := mustRSAKey(t)
	serverTpl := leafTemplate(t, 2, "EasyPN Integration Server", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	serverTpl.IPAddresses = []net.IP{net.ParseIP(serverVethIPv4)}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTpl, caTpl, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	clientKey := mustRSAKey(t)
	clientTpl := leafTemplate(t, 3, "EasyPN Integration Client", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTpl, caTpl, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	certs := testCerts{
		ca:         filepath.Join(dir, "ca.crt"),
		serverCert: filepath.Join(dir, "server.crt"),
		serverKey:  filepath.Join(dir, "server.key"),
		clientCert: filepath.Join(dir, "client.crt"),
		clientKey:  filepath.Join(dir, "client.key"),
	}
	writeCert(t, certs.ca, caDER)
	writeCert(t, certs.serverCert, serverDER)
	writeKey(t, certs.serverKey, serverKey)
	writeCert(t, certs.clientCert, clientDER)
	writeKey(t, certs.clientKey, clientKey)
	return certs
}

// leafTemplate builds a server or client certificate template with test network
// SANs suitable for the namespace transport addresses.
func leafTemplate(t *testing.T, serial int64, cn string, eku []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  eku,
	}
}

// mustRSAKey generates a test RSA key and fails immediately on entropy errors.
func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// writeCert writes one DER certificate as PEM for the binaries under test.
func writeCert(t *testing.T, path string, der []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}

// writeKey writes an RSA private key as PEM with owner-only permissions.
func writeKey(t *testing.T, path string, key *rsa.PrivateKey) {
	t.Helper()
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}
