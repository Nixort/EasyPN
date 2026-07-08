// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux && integration

// Package main is a small HTTPS probe used by integration tests.
//
// It performs one mTLS-authenticated POST to the EasyPN stream endpoint and
// exits successfully only when the observed HTTP status matches the expected
// status. Keeping this as a separate binary lets tests execute it inside a
// network namespace with the same tools used for the real client.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"
)

// main validates arguments, builds a strict TLS 1.3 client with mTLS, sends one
// stream request, and compares the returned status to the expected value.
func main() {
	if len(os.Args) != 8 {
		fmt.Fprintf(os.Stderr, "usage: probe url server-name ca cert key psk want-status\n")
		os.Exit(2)
	}

	caPEM, err := os.ReadFile(os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		fmt.Fprintln(os.Stderr, "invalid CA PEM")
		os.Exit(2)
	}

	cert, err := tls.LoadX509KeyPair(os.Args[4], os.Args[5])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	want, err := strconv.Atoi(os.Args[7])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ServerName:   os.Args[2],
			RootCAs:      pool,
			Certificates: []tls.Certificate{cert},
		}},
	}

	req, err := http.NewRequest(http.MethodPost, os.Args[1], bytes.NewReader(nil))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	req.Header.Set("Authorization", "Bearer "+os.Args[6])

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if resp.StatusCode != want {
		fmt.Fprintf(os.Stderr, "status=%d want=%d\n", resp.StatusCode, want)
		os.Exit(1)
	}
}
