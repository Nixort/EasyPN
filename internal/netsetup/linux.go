// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package netsetup contains Linux network configuration helpers.
//
// Functions in this package are the only place where EasyPN mutates routes,
// sysctls, iptables/ip6tables, and systemd-resolved state. Every persistent
// change that EasyPN creates should register a cleanup action immediately after
// success, which keeps failures and Ctrl+C exits from leaving stale system
// configuration behind.
package netsetup

import (
	"fmt"
	"net"
	"strings"

	"easypn/internal/system"
)

// Cleanup stores rollback actions for host network changes. Actions are executed
// in reverse order so dependent state is removed before the state it depends on.
type Cleanup struct {
	actions []cleanupAction
}

// cleanupAction names one rollback step so warnings identify the failed cleanup.
type cleanupAction struct {
	name string
	fn   func() error
}

// Add records a rollback step. Nil cleanup stacks are accepted so callers can
// share helpers in tests that do not need teardown.
func (c *Cleanup) Add(name string, fn func() error) {
	if c == nil || fn == nil {
		return
	}
	c.actions = append(c.actions, cleanupAction{name: name, fn: fn})
}

// Run executes all cleanup actions once, newest first. Errors are logged and
// cleanup continues because later actions may still repair important state.
func (c *Cleanup) Run(logf func(string, ...any)) {
	if c == nil {
		return
	}
	for i := len(c.actions) - 1; i >= 0; i-- {
		action := c.actions[i]
		if err := action.fn(); err != nil && logf != nil {
			logf("cleanup %s warning: %v", action.name, err)
		}
	}
	c.actions = nil
}

// Interface describes the TUN link configuration EasyPN applies with ip(8).
type Interface struct {
	Name  string
	CIDR  string
	CIDR6 string
	MTU   int
}

// ValidateInterfaceName enforces Linux IFNAMSIZ and a conservative character
// set before names are passed to iptables, resolvectl, or ip commands.
func ValidateInterfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("empty interface name")
	}
	if len(name) > 15 {
		return fmt.Errorf("interface name %q is too long: max 15 bytes", name)
	}
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			continue
		}
		return fmt.Errorf("invalid interface name %q: use letters, digits, underscore, dash or dot", name)
	}
	return nil
}

// ConfigureTUN brings the TUN interface up, sets MTU, and installs configured
// IPv4/IPv6 addresses. Address replacement is idempotent for repeated starts.
func ConfigureTUN(iface Interface) error {
	if err := ValidateInterfaceName(iface.Name); err != nil {
		return err
	}
	if iface.CIDR == "" && iface.CIDR6 == "" {
		return fmt.Errorf("empty TUN address")
	}
	if iface.MTU <= 0 || iface.MTU > 65535 {
		return fmt.Errorf("invalid MTU: %d", iface.MTU)
	}
	if iface.CIDR6 != "" && iface.MTU < 1280 {
		return fmt.Errorf("invalid IPv6 MTU %d: IPv6 requires at least 1280", iface.MTU)
	}

	if err := system.Run("ip", "link", "set", "dev", iface.Name, "mtu", fmt.Sprintf("%d", iface.MTU), "up"); err != nil {
		return err
	}
	if iface.CIDR != "" {
		if err := configureAddress(iface.Name, iface.CIDR); err != nil {
			return err
		}
	}
	if iface.CIDR6 != "" {
		if err := configureAddress(iface.Name, iface.CIDR6); err != nil {
			return err
		}
	}
	return nil
}

// configureAddress chooses the IPv4 or IPv6 ip(8) command based on the CIDR.
func configureAddress(devName, cidr string) error {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	if ip.To4() == nil {
		return system.Run("ip", "-6", "addr", "replace", cidr, "dev", devName)
	}
	return system.Run("ip", "addr", "replace", cidr, "dev", devName)
}

// DefaultRouteInfo contains only the route attributes EasyPN needs to install
// bypass and NAT rules.
type DefaultRouteInfo struct {
	Gateway string
	Device  string
}

// DefaultRoute returns the current IPv4 default route.
func DefaultRoute() (DefaultRouteInfo, error) {
	return defaultRoute("ip", "route", "show", "default")
}

// DefaultRouteIPv6 returns the current IPv6 default route.
func DefaultRouteIPv6() (DefaultRouteInfo, error) {
	return defaultRoute("ip", "-6", "route", "show", "default")
}

// defaultRoute parses ip route output for the gateway and device. It accepts
// routes without a gateway only when callers do not require one.
func defaultRoute(name string, args ...string) (DefaultRouteInfo, error) {
	out, err := system.Output(name, args...)
	if err != nil {
		return DefaultRouteInfo{}, err
	}
	fields := strings.Fields(out)
	var route DefaultRouteInfo
	for i := 0; i < len(fields)-1; i++ {
		switch fields[i] {
		case "via":
			route.Gateway = fields[i+1]
		case "dev":
			route.Device = fields[i+1]
		}
	}
	if route.Device == "" {
		return DefaultRouteInfo{}, fmt.Errorf("could not parse default route: %q", strings.TrimSpace(out))
	}
	return route, nil
}

// AddServerBypassRoutes pins the VPN server IPv4 address outside route-all.
// Without this /1 route splitting could send the TLS control connection into
// the tunnel it is trying to create.
func AddServerBypassRoutes(host string, cleanup *Cleanup) error {
	if host == "" {
		return fmt.Errorf("empty server host")
	}
	route, err := DefaultRoute()
	if err != nil {
		return err
	}
	if route.Gateway == "" {
		return fmt.Errorf("default route has no gateway; cannot install server bypass route")
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve server host %q: %w", host, err)
	}
	added := 0
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		dest := v4.String() + "/32"
		spec := []string{"via", route.Gateway, "dev", route.Device}
		if err := replaceRouteWithCleanup(nil, dest, spec, spec, cleanup); err != nil {
			return err
		}
		added++
	}
	if added == 0 {
		return nil
	}
	return nil
}

// AddServerBypassRoutesIPv6 installs the same control-connection bypass for
// IPv6-only or dual-stack servers. Missing IPv6 records are not fatal.
func AddServerBypassRoutesIPv6(host string, cleanup *Cleanup) error {
	if host == "" {
		return fmt.Errorf("empty server host")
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve server host %q: %w", host, err)
	}

	v6s := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() != nil {
			v6s = append(v6s, ip)
		}
	}
	if len(v6s) == 0 {
		return nil
	}

	route, err := DefaultRouteIPv6()
	if err != nil {
		return err
	}
	if route.Gateway == "" {
		return fmt.Errorf("IPv6 default route has no gateway; cannot install server bypass route")
	}

	for _, ip := range v6s {
		dest := ip.String() + "/128"
		spec := []string{"via", route.Gateway, "dev", route.Device}
		if err := replaceRouteWithCleanup([]string{"-6"}, dest, spec, spec, cleanup); err != nil {
			return err
		}
	}
	return nil
}

// RouteAllIPv4 redirects the IPv4 internet through the TUN device using two /1
// prefixes. This avoids replacing the system default route directly.
func RouteAllIPv4(tunName string, cleanup *Cleanup) error {
	if err := ValidateInterfaceName(tunName); err != nil {
		return err
	}
	if err := replaceRouteWithCleanup(nil, "0.0.0.0/1", []string{"dev", tunName}, []string{"dev", tunName}, cleanup); err != nil {
		return err
	}
	return replaceRouteWithCleanup(nil, "128.0.0.0/1", []string{"dev", tunName}, []string{"dev", tunName}, cleanup)
}

// RouteAllIPv6 redirects IPv6 internet traffic through the TUN device using two
// half-default prefixes.
func RouteAllIPv6(tunName string, cleanup *Cleanup) error {
	if err := ValidateInterfaceName(tunName); err != nil {
		return err
	}
	if err := replaceRouteWithCleanup([]string{"-6"}, "::/1", []string{"dev", tunName}, []string{"dev", tunName}, cleanup); err != nil {
		return err
	}
	return replaceRouteWithCleanup([]string{"-6"}, "8000::/1", []string{"dev", tunName}, []string{"dev", tunName}, cleanup)
}

// replaceRouteWithCleanup records the previous route, applies the EasyPN route,
// and restores or deletes it during cleanup. This avoids destroying pre-existing
// operator routes when EasyPN exits.
func replaceRouteWithCleanup(family []string, dest string, spec []string, deleteSpec []string, cleanup *Cleanup) error {
	oldRoute, hadOldRoute, err := currentRoute(family, dest)
	if err != nil {
		return err
	}

	args := appendRouteArgs(family, "replace", dest)
	args = append(args, spec...)
	if err := system.Run("ip", args...); err != nil {
		return err
	}

	cleanup.Add("route "+dest, func() error {
		if hadOldRoute {
			return restoreRoute(family, oldRoute)
		}
		args := appendRouteArgs(family, "delete", dest)
		args = append(args, deleteSpec...)
		return system.Run("ip", args...)
	})
	return nil
}

// currentRoute captures the first existing route line for a destination.
func currentRoute(family []string, dest string) (string, bool, error) {
	args := appendRouteArgs(family, "show", dest)
	out, err := system.Output("ip", args...)
	if err != nil {
		return "", false, err
	}
	line := firstNonEmptyLine(out)
	return line, line != "", nil
}

// restoreRoute replays a previously captured ip route line with replace.
func restoreRoute(family []string, routeLine string) error {
	fields := strings.Fields(routeLine)
	if len(fields) == 0 {
		return nil
	}
	args := append(append([]string{}, family...), "route", "replace")
	args = append(args, fields...)
	return system.Run("ip", args...)
}

// appendRouteArgs builds the common ip route argument prefix without mutating
// the caller-provided family slice.
func appendRouteArgs(family []string, op string, dest string) []string {
	args := append(append([]string{}, family...), "route", op)
	if dest != "" {
		args = append(args, dest)
	}
	return args
}

// firstNonEmptyLine extracts the route line that ip(8) printed, ignoring blank
// spacing around command output.
func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// SetupNAT enables IPv4 forwarding and installs MASQUERADE/FORWARD rules for
// tunnel clients. Rules that already exist are left owned by the operator and
// are not removed by cleanup.
func SetupNAT(tunName, outIface string, cleanup *Cleanup) error {
	if err := ValidateInterfaceName(tunName); err != nil {
		return err
	}
	iface := outIface
	if iface == "" {
		route, err := DefaultRoute()
		if err != nil {
			return err
		}
		iface = route.Device
	}
	if iface == "" {
		return fmt.Errorf("empty NAT output interface")
	}

	if err := setSysctlWithCleanup("net.ipv4.ip_forward", "1", cleanup); err != nil {
		return err
	}
	rules := []tableRule{
		{table: "nat", args: []string{"POSTROUTING", "-o", iface, "-j", "MASQUERADE"}},
		{args: []string{"FORWARD", "-i", tunName, "-o", iface, "-j", "ACCEPT"}},
		{args: []string{"FORWARD", "-i", iface, "-o", tunName, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"}},
	}
	for _, rule := range rules {
		if err := ensureTables("iptables", rule.table, cleanup, rule.args...); err != nil {
			return err
		}
	}
	return nil
}

// SetupNAT6 enables IPv6 forwarding and installs NAT66/FORWARD rules when the
// operator explicitly enables IPv6 NAT.
func SetupNAT6(tunName, outIface string, cleanup *Cleanup) error {
	if err := ValidateInterfaceName(tunName); err != nil {
		return err
	}
	iface := outIface
	if iface == "" {
		route, err := DefaultRouteIPv6()
		if err != nil {
			return err
		}
		iface = route.Device
	}
	if iface == "" {
		return fmt.Errorf("empty IPv6 NAT output interface")
	}

	if err := setSysctlWithCleanup("net.ipv6.conf.all.forwarding", "1", cleanup); err != nil {
		return err
	}
	rules := []tableRule{
		{table: "nat", args: []string{"POSTROUTING", "-o", iface, "-j", "MASQUERADE"}},
		{args: []string{"FORWARD", "-i", tunName, "-o", iface, "-j", "ACCEPT"}},
		{args: []string{"FORWARD", "-i", iface, "-o", tunName, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"}},
	}
	for _, rule := range rules {
		if err := ensureTables("ip6tables", rule.table, cleanup, rule.args...); err != nil {
			return err
		}
	}
	return nil
}

// SetupMSSClamp installs TCPMSS clamp-to-PMTU rules for forwarded TCP SYNs. This
// reduces black-hole MTU failures when VPN packets cross lower-MTU paths.
func SetupMSSClamp(tunName string, ipv4 bool, ipv6 bool, cleanup *Cleanup) error {
	if err := ValidateInterfaceName(tunName); err != nil {
		return err
	}
	if ipv4 {
		if err := setupMSSClampFor("iptables", tunName, cleanup); err != nil {
			return fmt.Errorf("IPv4 MSS clamp: %w", err)
		}
	}
	if ipv6 {
		if err := setupMSSClampFor("ip6tables", tunName, cleanup); err != nil {
			return fmt.Errorf("IPv6 MSS clamp: %w", err)
		}
	}
	return nil
}

// setupMSSClampFor applies one IPv4 or IPv6 mangle-table rule.
func setupMSSClampFor(binary, tunName string, cleanup *Cleanup) error {
	rule := []string{"FORWARD", "-i", tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}
	return ensureTables(binary, "mangle", cleanup, rule...)
}

// tableRule holds one iptables/ip6tables rule with an optional table name.
type tableRule struct {
	table string
	args  []string
}

// setSysctlWithCleanup records the previous sysctl value and restores it only
// when EasyPN actually changed it.
func setSysctlWithCleanup(key, value string, cleanup *Cleanup) error {
	old, err := system.Output("sysctl", "-n", key)
	if err != nil {
		return err
	}
	old = strings.TrimSpace(old)
	if err := system.Run("sysctl", "-w", key+"="+value); err != nil {
		return err
	}
	if old != "" && old != value {
		cleanup.Add("sysctl "+key, func() error {
			return system.Run("sysctl", "-w", key+"="+old)
		})
	}
	return nil
}

// ensureTables adds a firewall rule only when it is missing. Cleanup deletes only
// rules EasyPN created, preserving pre-existing operator policy.
func ensureTables(binary, table string, cleanup *Cleanup, rule ...string) error {
	check := tableCommand(table, "-C", rule...)
	if system.Run(binary, check...) == nil {
		return nil
	}

	add := tableCommand(table, "-A", rule...)
	if err := system.Run(binary, add...); err != nil {
		return err
	}

	delete := tableCommand(table, "-D", rule...)
	cleanup.Add(binary+" "+strings.Join(delete, " "), func() error {
		return system.Run(binary, delete...)
	})
	return nil
}

// tableCommand assembles iptables arguments for check, append, and delete
// operations.
func tableCommand(table, op string, rule ...string) []string {
	args := []string{}
	if table != "" {
		args = append(args, "-t", table)
	}
	args = append(args, op)
	args = append(args, rule...)
	return args
}

// ConfigureResolvedDNS routes all DNS lookups through the TUN link using
// systemd-resolved. Cleanup is registered immediately after the first successful
// mutation so partial setup failures still revert DNS state.
func ConfigureResolvedDNS(tunName string, servers []string, cleanup *Cleanup) error {
	if err := ValidateInterfaceName(tunName); err != nil {
		return err
	}
	servers = cleanStrings(servers)
	if len(servers) == 0 {
		return nil
	}
	args := append([]string{"dns", tunName}, servers...)
	if err := system.Run("resolvectl", args...); err != nil {
		return err
	}
	cleanup.Add("resolved DNS "+tunName, func() error {
		return system.Run("resolvectl", "revert", tunName)
	})
	if err := system.Run("resolvectl", "domain", tunName, "~."); err != nil {
		return err
	}
	if err := system.Run("resolvectl", "default-route", tunName, "yes"); err != nil {
		return err
	}
	return nil
}

// cleanStrings trims optional string lists and removes empty entries.
func cleanStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}
