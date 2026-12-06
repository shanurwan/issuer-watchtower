package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/shanurwan/issuer-watchtower/internal/alert"
	"github.com/shanurwan/issuer-watchtower/internal/chain"
	"github.com/shanurwan/issuer-watchtower/internal/ofac"
	"github.com/shanurwan/issuer-watchtower/internal/offchain"
	"github.com/shanurwan/issuer-watchtower/internal/rules"
)

type StandaloneResult struct {
	Config        string   `json:"config"`
	TruthURL      string   `json:"truth_url"`
	AlertsAtStart int      `json:"alerts_at_start"`
	AttackAlerts  []string `json:"attack_alert_lines"`
	Detected      bool     `json:"detected"`
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// standalone runs the watchtower the way it runs outside the drill: config
// from a YAML file, off-chain truth over HTTP, alerts as JSON lines.
func (d *Drill) standalone(outDir string) (*StandaloneResult, error) {
	if err := d.reset(); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: d.book}
	go srv.Serve(ln)
	defer srv.Close()

	cfg := *d.cfg
	cfg.Truth = "http://" + ln.Addr().String() + "/"
	cfg.StatePath = filepath.Join(os.TempDir(), "iw-standalone-cursor.json")
	cfg.OFACSource = d.sdnPath // the watchtower reads SDN.XML itself
	os.Remove(cfg.StatePath)
	defer os.Remove(cfg.StatePath)
	b, err := yaml.Marshal(&cfg)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(outDir, "watch.drill.yaml")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return nil, err
	}
	loaded, err := rules.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	c, err := chain.Dial(loaded.RPC)
	if err != nil {
		return nil, err
	}
	out := &lockedBuf{}
	eng := rules.New(loaded, c, func() (offchain.Truth, error) { return offchain.FetchBook(loaded.Truth) }, d.cal, alert.NewWriter(out, 0))
	eng.OFAC = ofac.Cached(loaded.OFACSource, loaded.OFACRefresh)
	if err := eng.Bootstrap(d.ctx); err != nil {
		return nil, err
	}
	res := &StandaloneResult{Config: path, TruthURL: loaded.Truth, AlertsAtStart: strings.Count(out.String(), "\n")}
	ctx, cancel := context.WithCancel(d.ctx)
	done := make(chan struct{})
	go func() { _ = eng.Run(ctx); close(done) }()
	time.Sleep(500 * time.Millisecond)
	if err := d.send(kSubscriber, d.st.IssuanceManager, chain.Pack("subscribe", d.st.TokenCAT, devAddr(kAP2), units(700_000))); err != nil {
		cancel()
		return nil, err
	}
	for t := time.Now(); time.Since(t) < 10*time.Second && !strings.Contains(out.String(), "mint-without-settlement"); {
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second)
	cancel()
	<-done
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l != "" {
			res.AttackAlerts = append(res.AttackAlerts, l)
		}
	}
	res.Detected = strings.Contains(out.String(), "mint-without-settlement")
	return res, nil
}
