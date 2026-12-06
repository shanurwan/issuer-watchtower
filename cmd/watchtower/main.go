// Command watchtower watches an issuer's contracts and pages on the
// conditions the contracts cannot stop on their own.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/shanurwan/issuer-watchtower/internal/alert"
	"github.com/shanurwan/issuer-watchtower/internal/calendar"
	"github.com/shanurwan/issuer-watchtower/internal/chain"
	"github.com/shanurwan/issuer-watchtower/internal/ofac"
	"github.com/shanurwan/issuer-watchtower/internal/offchain"
	"github.com/shanurwan/issuer-watchtower/internal/rules"
)

func main() {
	cfgPath := flag.String("config", "config/watch.yaml", "watchtower config")
	flag.Parse()

	cfg, err := rules.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	c, err := chain.Dial(cfg.RPC)
	if err != nil {
		log.Fatal(err)
	}
	var cal *calendar.Calendar
	if cfg.Calendar != "" {
		if cal, err = calendar.Load(cfg.Calendar); err != nil {
			log.Fatal(err)
		}
	}
	truth := func() (offchain.Truth, error) { return offchain.FetchBook(cfg.Truth) }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	eng := rules.New(cfg, c, truth, cal, alert.NewWriter(os.Stdout, cfg.Renotify))
	if cfg.OFACSource != "" {
		eng.OFAC = ofac.Cached(cfg.OFACSource, cfg.OFACRefresh)
	}
	if err := eng.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
