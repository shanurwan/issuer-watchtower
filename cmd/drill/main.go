// Command drill runs the watchtower against a production-shaped issuer stack
// on Anvil: four weeks of normal operations (false-positive test), then one
// scenario per stolen key or broken feed (detection test), then the
// sanctions keeper against corrupted and changing OFAC publications.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shanurwan/issuer-watchtower/internal/alert"
	"github.com/shanurwan/issuer-watchtower/internal/calendar"
	"github.com/shanurwan/issuer-watchtower/internal/chain"
	"github.com/shanurwan/issuer-watchtower/internal/keeper"
	"github.com/shanurwan/issuer-watchtower/internal/ofac"
	"github.com/shanurwan/issuer-watchtower/internal/offchain"
	"github.com/shanurwan/issuer-watchtower/internal/rules"
)

var (
	ny, _ = time.LoadLocation("America/New_York")
	e18   = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
)

func units(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), e18) }

type Drill struct {
	ctx     context.Context
	rpc     string
	c       *chain.Client
	anvil   chain.Anvil
	s       [12]*chain.Signer
	st      *Stack
	cfg     *rules.Config
	cal     *calendar.Calendar
	book    *offchain.Book
	sdn     []byte
	sdnPath string
	list    *ofac.List
	kstate  *keeper.State

	truthDown bool
	ofacView  *ofac.List // the watchtower's own OFAC list, separate from the keeper's feed

	baseSnap string
	baseBook *offchain.Book
	baseKeep *keeper.State
}

func main() {
	rpc := flag.String("rpc", "http://iw-anvil:8545", "anvil RPC")
	stackPath := flag.String("stack", "stack/stack.json", "addresses written by stack/up.sh")
	calPath := flag.String("calendar", "config/sifma-us.yaml", "market calendar")
	sdnPath := flag.String("sdn", "data/SDN.XML", "OFAC SDN.XML")
	out := flag.String("out", "results", "results directory")
	only := flag.String("only", "", "run one part: replay, attacks, keeper, standalone")
	flag.Parse()
	log.SetFlags(0)

	ctx := context.Background()
	d := &Drill{ctx: ctx, rpc: *rpc}
	var err error
	must := func(err error) {
		if err != nil {
			log.Fatal(err)
		}
	}
	d.c, err = chain.Dial(*rpc)
	must(err)
	d.anvil = chain.Anvil{C: d.c}
	for i := range devKeys {
		d.s[i], err = chain.NewSigner(d.c, devKeys[i])
		must(err)
	}
	d.st, err = loadStack(*stackPath)
	must(err)
	d.cfg = watchConfig(d.st, *rpc, 250*time.Millisecond)
	d.cal, err = calendar.Load(*calPath)
	must(err)
	d.sdnPath = *sdnPath
	d.sdn, err = os.ReadFile(*sdnPath)
	must(err)
	d.list, err = ofac.Parse(bytes.NewReader(d.sdn))
	must(err)

	must(d.setup())
	res := Results{Stack: *d.st, SDNPublished: d.list.Published.Format("2006-01-02"), SDNEVMAddrs: len(d.list.Addrs)}
	if *only == "" || *only == "replay" {
		res.Replay, err = d.replay()
		must(err)
	}
	if *only == "" || *only == "attacks" {
		res.Attacks, err = d.attacks()
		must(err)
	}
	if *only == "" || *only == "keeper" {
		res.Keeper, err = d.keeperDrills()
		must(err)
	}
	must(os.MkdirAll(*out, 0o755))
	if *only == "" || *only == "standalone" {
		res.Standalone, err = d.standalone(*out)
		must(err)
		log.Printf("standalone: config %s, truth %s, %d alerts at start, detected=%v", res.Standalone.Config, res.Standalone.TruthURL, res.Standalone.AlertsAtStart, res.Standalone.Detected)
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	name := filepath.Join(*out, "drill-"+time.Now().UTC().Format("20060102-150405")+".json")
	must(os.WriteFile(name, b, 0o644))
	printSummary(res)
	log.Printf("wrote %s", name)
}

// ---------------------------------------------------------------- setup

func (d *Drill) now() time.Time {
	_, t, err := d.c.Head(d.ctx)
	if err != nil {
		log.Fatal(err)
	}
	return t
}

func (d *Drill) send(slot int, to common.Address, data []byte) error {
	_, err := d.s[slot].Send(d.ctx, to, data)
	return err
}

func (d *Drill) at(t time.Time) error { return d.anvil.SetNextTime(d.ctx, t) }

func (d *Drill) mineAt(t time.Time) error { return d.anvil.MineAt(d.ctx, t) }

func (d *Drill) pushNAV(feed, token common.Address, price int64, t time.Time) error {
	if err := d.at(t); err != nil {
		return err
	}
	if err := d.send(kNAV, feed, chain.Pack("updateAnswer", big.NewInt(price))); err != nil {
		return err
	}
	return nil
}

func (d *Drill) subscribe(ref string, token common.Address, ap int, n int64) error {
	amt := units(n)
	d.book.AddCustody(token, amt) // the custodian holds the bond before the mint
	d.book.AddSettledOrder(offchain.Order{Ref: ref, Token: token, Recipient: devAddr(ap), Amount: amt})
	return d.send(kSubscriber, d.st.IssuanceManager, chain.Pack("subscribe", token, devAddr(ap), amt))
}

func (d *Drill) redeemFlow(token common.Address, ap int, n int64) error {
	amt := units(n)
	if err := d.send(ap, token, chain.Pack("transfer", d.st.IssuanceManager, amt)); err != nil {
		return err
	}
	if err := d.send(kRedeemer, d.st.IssuanceManager, chain.Pack("redeem", token, devAddr(ap), amt)); err != nil {
		return err
	}
	d.book.AddCustody(token, new(big.Int).Neg(amt)) // the bond is sold after the burn
	return nil
}

func (d *Drill) mirror() chain.Mirror {
	return chain.Mirror{C: d.c, S: d.s[kKeeper], At: d.st.SanctionsMirror}
}

// setup brings the deployed stack to a normal operating state: keeper sync,
// first NAV pushes, two subscriptions. That state is the base snapshot every
// scenario starts from.
func (d *Drill) setup() error {
	d.book = offchain.NewBook()
	d.book.ApproveKYC(devAddr(kAP1))
	d.book.ApproveKYC(devAddr(kAP2))
	d.ofacView = d.list

	d.kstate = keeper.NewState()
	rep, err := keeper.Sync(d.list, d.kstate, d.mirror(), keeper.DefaultOptions(), d.now())
	if err != nil {
		return fmt.Errorf("initial keeper sync: %w", err)
	}
	log.Printf("setup: keeper wrote %d OFAC-listed EVM addresses (SDN published %s)", len(rep.Added), d.list.Published.Format("2006-01-02"))

	t := d.now().Add(time.Minute)
	d.book.SetReferenceNAV(d.st.TokenCAT, big.NewInt(98_000_000), t)
	d.book.SetReferenceNAV(d.st.TokenCITI, big.NewInt(101_000_000), t)
	if err := d.pushNAV(d.st.NavCAT, d.st.TokenCAT, 98_000_000, t); err != nil {
		return fmt.Errorf("first NAV push: %w", err)
	}
	if err := d.pushNAV(d.st.NavCITI, d.st.TokenCITI, 101_000_000, t.Add(time.Second)); err != nil {
		return err
	}
	if err := d.subscribe("ORD-0001", d.st.TokenCAT, kAP1, 250_000); err != nil {
		return fmt.Errorf("first subscription: %w", err)
	}
	if err := d.subscribe("ORD-0002", d.st.TokenCITI, kAP2, 100_000); err != nil {
		return err
	}

	// The base state must be clean before any scenario means anything.
	mem := alert.NewMemory()
	eng := d.engine(mem)
	if err := eng.Bootstrap(d.ctx); err != nil {
		return err
	}
	if err := eng.Poll(d.ctx); err != nil {
		return err
	}
	if a := mem.Snapshot(); len(a) > 0 {
		for _, x := range a {
			log.Printf("  base alert: %s %s", x.Rule, x.Summary)
		}
		return fmt.Errorf("base state raised %d alerts; fix the stack or the matrix first", len(a))
	}
	log.Printf("setup: base state audited clean at %s", d.now().In(ny).Format("Mon 2006-01-02 15:04 MST"))

	d.baseBook, d.baseKeep = d.book.Clone(), d.kstate.Clone()
	d.baseSnap, err = d.anvil.Snapshot(d.ctx)
	return err
}

// reset returns chain, book and keeper state to the base snapshot.
func (d *Drill) reset() error {
	if err := d.anvil.Revert(d.ctx, d.baseSnap); err != nil {
		return err
	}
	var err error
	if d.baseSnap, err = d.anvil.Snapshot(d.ctx); err != nil { // anvil consumes a snapshot on revert
		return err
	}
	d.book, d.kstate = d.baseBook.Clone(), d.baseKeep.Clone()
	d.ofacView = d.list
	return nil
}

// engine builds a fresh watchtower on its own connection, reading the drill's
// book as off-chain truth.
func (d *Drill) engine(sink alert.Sink) *rules.Engine {
	return d.withOFAC(rules.New(d.cfg, d.dial(), d.truthFn(), d.cal, sink))
}

func (d *Drill) withOFAC(e *rules.Engine) *rules.Engine {
	e.OFAC = func() (*ofac.List, error) { return d.ofacView, nil }
	return e
}

func (d *Drill) dial() *chain.Client {
	c, err := chain.Dial(d.rpc)
	if err != nil {
		log.Fatal(err)
	}
	return c
}

func (d *Drill) truthFn() func() (offchain.Truth, error) {
	return func() (offchain.Truth, error) {
		if d.truthDown {
			return nil, fmt.Errorf("GET /settled-orders: 503 Service Unavailable")
		}
		return d.book, nil
	}
}

// ---------------------------------------------------------------- replay

type ReplayResult struct {
	From, To        string
	HourlyPolls     int
	NonTradingPolls int
	TradingDays     int
	NAVPushes       int
	Subscriptions   int
	Redemptions     int
	Onboardings     int
	Alerts          []alert.Alert
}

// replay runs four weeks of ordinary issuer operations, hour by hour in chain
// time, through Christmas and New Year closures. Every alert here is a false
// positive.
func (d *Drill) replay() (*ReplayResult, error) {
	if err := d.reset(); err != nil {
		return nil, err
	}
	mem := alert.NewMemory()
	eng := d.engine(mem)
	if err := eng.Bootstrap(d.ctx); err != nil {
		return nil, err
	}
	rng := rand.New(rand.NewSource(20261207))
	res := &ReplayResult{}
	ref := map[common.Address]int64{d.st.TokenCAT: 98_000_000, d.st.TokenCITI: 101_000_000}
	feeds := map[common.Address]common.Address{d.st.TokenCAT: d.st.NavCAT, d.st.TokenCITI: d.st.NavCITI}
	tokens := []common.Address{d.st.TokenCAT, d.st.TokenCITI}
	order := 100

	start := d.now().In(ny).Truncate(time.Hour).Add(time.Hour)
	end := time.Date(2027, 1, 1, 23, 0, 0, 0, ny)
	res.From, res.To = start.Format(time.RFC3339), end.Format(time.RFC3339)
	lastDay := ""
	for h := start; !h.After(end); h = h.Add(time.Hour) {
		trading, err := d.cal.IsTradingDay(h)
		if err != nil {
			return nil, err
		}
		if day := h.Format("2006-01-02"); trading && day != lastDay {
			lastDay = day
			res.TradingDays++
		}
		cut := d.cal.CloseOf(h)
		cursor := h
		next := func() time.Time { cursor = cursor.Add(time.Second); return cursor }

		if trading && h.Hour() == 10 {
			// Primary market activity for the day.
			if rng.Intn(100) < 60 {
				tok, ap := tokens[rng.Intn(2)], kAP1+rng.Intn(2)
				order++
				if err := d.at(next()); err != nil {
					return nil, err
				}
				if err := d.subscribe(fmt.Sprintf("ORD-%04d", order), tok, ap, int64(10_000+rng.Intn(150_000))); err != nil {
					return nil, fmt.Errorf("replay subscribe %s: %w", h, err)
				}
				res.Subscriptions++
			}
			if rng.Intn(100) < 35 {
				tok, ap := tokens[rng.Intn(2)], kAP1+rng.Intn(2)
				bal, err := d.c.Uint(d.ctx, tok, "balanceOf", devAddr(ap))
				if err != nil {
					return nil, err
				}
				n := new(big.Int).Quo(bal, e18).Int64() / 5
				if n > 0 {
					if err := d.at(next()); err != nil {
						return nil, err
					}
					if err := d.redeemFlow(tok, ap, n); err != nil {
						return nil, fmt.Errorf("replay redeem %s: %w", h, err)
					}
					res.Redemptions++
				}
			}
			if h.Day() == 10 && h.Month() == time.December {
				// A new authorised participant passes KYC and is whitelisted.
				ap := devAddr(kIssuancePauser).Big()
				newAP := common.BigToAddress(ap.Add(ap, big.NewInt(1)))
				d.book.ApproveKYC(newAP)
				if err := d.at(next()); err != nil {
					return nil, err
				}
				if err := d.send(kCompliance, d.st.IssuanceManager, chain.Pack("addToWhitelist", newAP)); err != nil {
					return nil, err
				}
				res.Onboardings++
			}
		}
		if trading && h.Equal(cut.Add(time.Hour).Truncate(time.Hour)) {
			// Daily NAV: the reference moves, the issuer computes its own NAV a
			// few bps away from the vendor's, and pushes it after the cut-off.
			for _, tok := range tokens {
				ref[tok] += ref[tok] * int64(rng.Intn(51)-25) / 10000
				d.book.SetReferenceNAV(tok, big.NewInt(ref[tok]), h)
				own := ref[tok] + ref[tok]*int64(rng.Intn(7)-3)/10000
				if err := d.pushNAV(feeds[tok], tok, own, next()); err != nil {
					return nil, fmt.Errorf("replay NAV %s: %w", h, err)
				}
				res.NAVPushes++
			}
		}
		if err := d.mineAt(h.Add(30 * time.Minute)); err != nil {
			return nil, err
		}
		if err := eng.Poll(d.ctx); err != nil {
			return nil, err
		}
		res.HourlyPolls++
		if !trading {
			res.NonTradingPolls++
		}
	}
	res.Alerts = mem.Snapshot()
	log.Printf("replay: %d hourly polls (%d on non-trading days), %d NAV pushes, %d subscriptions, %d redemptions -> %d alerts",
		res.HourlyPolls, res.NonTradingPolls, res.NAVPushes, res.Subscriptions, res.Redemptions, len(res.Alerts))
	return res, nil
}
