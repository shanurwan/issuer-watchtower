// Package alert defines what the watchtower emits and where it goes.
package alert

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

type Severity string

const (
	Info     Severity = "info"
	High     Severity = "high"     // page during working hours
	Critical Severity = "critical" // page now
)

type Alert struct {
	Rule     string            `json:"rule"`
	Severity Severity          `json:"severity"`
	Summary  string            `json:"summary"`
	Fields   map[string]string `json:"fields,omitempty"`
	// Where it came from on chain (zero for state checks).
	Block  uint64 `json:"block,omitempty"`
	TxHash string `json:"tx,omitempty"`
	// ChainTime is the timestamp of the block that triggered the alert, or of
	// the head block for periodic checks. DetectedAt is wall clock.
	ChainTime  time.Time `json:"chain_time"`
	DetectedAt time.Time `json:"detected_at"`
}

// Key identifies an alert for de-duplication: the same condition seen on
// every poll must page once, not every few seconds.
func (a Alert) Key() string {
	if a.TxHash != "" {
		return a.Rule + "|" + a.TxHash + "|" + a.Fields["subject"]
	}
	return a.Rule + "|" + a.Fields["subject"]
}

type Sink interface {
	Emit(Alert)
}

// Writer emits alerts as JSON lines (stdout, a file, a log shipper).
// Alerts tied to a transaction page once. Alerts about a standing condition
// (supply above custody, a missing role, an unreachable endpoint) page again
// every Renotify while the condition holds, so a second incident weeks later
// is not swallowed by the first one's de-duplication.
type Writer struct {
	mu       sync.Mutex
	W        io.Writer
	Renotify time.Duration
	seen     map[string]time.Time
}

func NewWriter(w io.Writer, renotify time.Duration) *Writer {
	return &Writer{W: w, Renotify: renotify, seen: map[string]time.Time{}}
}

func (w *Writer) Emit(a Alert) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if last, ok := w.seen[a.Key()]; ok && (a.TxHash != "" || w.Renotify == 0 || time.Since(last) < w.Renotify) {
		return
	}
	w.seen[a.Key()] = time.Now()
	if len(w.seen) > 50000 { // forget transaction alerts older than a week
		for k, t := range w.seen {
			if time.Since(t) > 7*24*time.Hour {
				delete(w.seen, k)
			}
		}
	}
	b, _ := json.Marshal(a)
	fmt.Fprintln(w.W, string(b))
}

// Memory keeps alerts for tests and drills.
type Memory struct {
	mu     sync.Mutex
	seen   map[string]bool
	Alerts []Alert
	notify chan struct{}
}

func NewMemory() *Memory { return &Memory{seen: map[string]bool{}, notify: make(chan struct{}, 1)} }

func (m *Memory) Emit(a Alert) {
	m.mu.Lock()
	if m.seen[a.Key()] {
		m.mu.Unlock()
		return
	}
	m.seen[a.Key()] = true
	m.Alerts = append(m.Alerts, a)
	m.mu.Unlock()
	select {
	case m.notify <- struct{}{}:
	default:
	}
}

func (m *Memory) Snapshot() []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Alert(nil), m.Alerts...)
}

// Has reports whether any alert of the rule has been emitted.
func (m *Memory) Has(rule string) bool {
	for _, a := range m.Snapshot() {
		if a.Rule == rule {
			return true
		}
	}
	return false
}

func (m *Memory) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Alerts = nil
	m.seen = map[string]bool{}
}

// Wait blocks until an alert matching ok arrives or the timeout passes.
func (m *Memory) Wait(timeout time.Duration, ok func(Alert) bool) (Alert, bool) {
	deadline := time.Now().Add(timeout)
	for {
		for _, a := range m.Snapshot() {
			if ok(a) {
				return a, true
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return Alert{}, false
		}
		select {
		case <-m.notify:
		case <-time.After(left):
		}
	}
}

// Multi fans out to several sinks.
type Multi []Sink

func (ms Multi) Emit(a Alert) {
	for _, s := range ms {
		s.Emit(a)
	}
}
