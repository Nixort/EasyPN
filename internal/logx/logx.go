// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package logx provides a tiny structured logger.
//
// EasyPN keeps logging dependency-free, but still emits stable key=value lines
// that are easy for systemd-journald, grep, and simple monitoring scripts to
// parse. The logger serializes writes so concurrent packet pumps cannot mix log
// records together.
package logx

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Field is one key=value attribute attached to a log event. Keys are sanitized
// before output so logs remain parser-friendly.
type Field struct {
	Key   string
	Value any
}

// Logger writes serialized structured log lines for one component. The mutex is
// intentionally inside the logger because packet pumps log from goroutines.
type Logger struct {
	component string
	mu        sync.Mutex
	out       *log.Logger
}

// New creates a component logger that writes to stderr with no standard-library
// prefixes; timestamps and levels are emitted as explicit fields instead.
func New(component string) *Logger {
	return &Logger{component: component, out: log.New(os.Stderr, "", 0)}
}

// F creates a structured field. It is intentionally tiny so call sites stay
// readable without pulling in a logging dependency.
func F(key string, value any) Field { return Field{Key: key, Value: value} }

// Err converts an error into the conventional error field while safely handling
// nil errors.
func Err(err error) Field {
	if err == nil {
		return Field{Key: "error", Value: ""}
	}
	return Field{Key: "error", Value: err.Error()}
}

// Info records a normal operational event.
func (l *Logger) Info(event string, fields ...Field) { l.write("info", event, fields...) }

// Warn records a recoverable problem or degraded state.
func (l *Logger) Warn(event string, fields ...Field) { l.write("warn", event, fields...) }

// Error records a failure that should be visible to operators.
func (l *Logger) Error(event string, fields ...Field) { l.write("error", event, fields...) }

// Printf adapts legacy callback-style logging to structured output. Cleanup and
// packet-pump helpers use this to avoid depending directly on Logger.
func (l *Logger) Printf(format string, args ...any) {
	l.write("info", "message", Field{Key: "msg", Value: fmt.Sprintf(format, args...)})
}

// Fatal logs the error and exits the process. Callers use it only at top-level
// boundaries where returning the error is no longer useful.
func (l *Logger) Fatal(err error) {
	l.Error("fatal", Err(err))
	os.Exit(1)
}

// write formats a single log line. Values are quoted only when needed so common
// machine-readable fields stay compact and shell-friendly.
func (l *Logger) write(level, event string, fields ...Field) {
	if l == nil {
		return
	}
	parts := []string{
		"ts=" + quote(time.Now().UTC().Format(time.RFC3339)),
		"level=" + quote(level),
		"component=" + quote(l.component),
		"event=" + quote(event),
	}
	for _, f := range fields {
		if f.Key == "" {
			continue
		}
		parts = append(parts, safeKey(f.Key)+"="+quote(fmt.Sprint(f.Value)))
	}
	line := strings.Join(parts, " ")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out.Print(line)
}

// safeKey limits field names to characters that work well in key=value logs.
func safeKey(key string) string {
	var b strings.Builder
	for _, r := range key {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	if b.Len() == 0 {
		return "field"
	}
	return b.String()
}

// quote preserves compact unquoted values but uses strconv.Quote when spaces or
// escape-sensitive characters would make parsing ambiguous.
func quote(value string) string {
	if value == "" {
		return strconv.Quote("")
	}
	for _, r := range value {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '"' || r == '\\' {
			return strconv.Quote(value)
		}
	}
	return value
}
