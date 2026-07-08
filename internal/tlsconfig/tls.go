// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package tlsconfig builds TLS 1.3 configurations for the client and server.
//
// EasyPN relies on the standard library TLS stack. This package centralizes CA
// loading, optional client certificates, and optional server-side mTLS so both
// commands share the same security behavior.
package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// Client builds a TLS 1.3 client config. A custom CA pins trust to the EasyPN
// deployment CA, and cert/key enable client authentication when the server
// requires mTLS.
func Client(serverName, caFile, certFile, keyFile string, insecure bool) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
	}
	if caFile != "" {
		pool, err := LoadCertPool(caFile)
		if err != nil {
			return nil, fmt.Errorf("load CA: %w", err)
		}
		cfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, fmt.Errorf("client certificate and key must be set together")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// Server builds a TLS 1.3 server config. When clientCAFile is set, every stream
// request must present a certificate chaining to that CA.
func Server(clientCAFile string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}
	if clientCAFile != "" {
		pool, err := LoadCertPool(clientCAFile)
		if err != nil {
			return nil, fmt.Errorf("load client CA: %w", err)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// LoadCertPool reads one PEM bundle and returns it as an x509 CertPool. Empty or
// malformed PEM files are rejected to avoid accidentally trusting system roots.
func LoadCertPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no PEM certificates found in %s", path)
	}
	return pool, nil
}
