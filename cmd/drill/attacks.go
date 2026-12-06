package main

import (
	"context"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/shanurwan/issuer-watchtower/internal/alert"
	"github.com/shanurwan/issuer-watchtower/internal/chain"
	"github.com/shanurwan/issuer-watchtower/internal/rules"
)

type AttackResult struct {
	Name       string        `json:"name"`
	Modeled    string        `json:"modeled_on"`
	Action     string        `json:"action"`
	OnChain    string        `json:"on_chain_outcome"`
	Expect     []string      `json:"expected_rules"`
	Fired      []string      `json:"fired_rules"`
	Detected   bool          `json:"detected"`
	Manual     bool          `json:"manual"`               // drives chain time itself; no latency
	LatencyMs  int64         `json:"latency_ms"`           // wall clock, tx mined -> first expected alert
	Headroom   string        `json:"headroom,omitempty"`   // chain time left before the attack can go further
	Unexpected []alert.Alert `json:"unexpected,omitempty"` // alerts outside the expected set
	Alerts     []alert.Alert `json:"alerts"`
	Error      string        `json:"error,omitempty"`
}

type scenario struct {
	name, modeled, action string
	expect                []string
	// run performs the attack. It returns when the attacking transaction is
	// mined, plus the headroom the design leaves after it.
	run func(d *Drill) (onChain, headroom string, err error)
	// manual scenarios drive time themselves and poll the engine directly.
	manual bool
	// truthDown makes the off-chain truth endpoint fail for the whole run.
	truthDown bool
}

func (d *Drill) scenarios() []scenario {
	st := d.st
	attacker := devAddr(kAttacker)
	timelockCall := func(target common.Address, data []byte, salt string) error {
		return d.send(kGovernance, st.Timelock, chain.Pack("schedule", target, big.NewInt(0), data,
			[32]byte{}, crypto.Keccak256Hash([]byte(salt)), big.NewInt(int64((48*time.Hour).Seconds()))))
	}
	return []scenario{
		{
			name: "stolen subscriber key mints unbacked tokens", modeled: "Resolv USR, Mar 2026 (minting role on a single key, no mint limits)",
			action: "SUBSCRIBER_ROLE key calls subscribe(CAT28, ap2, 700,000) with no broker-settled order",
			expect: []string{"mint-without-settlement", "supply-exceeds-custody"},
			run: func(d *Drill) (string, string, error) {
				err := d.send(kSubscriber, st.IssuanceManager, chain.Pack("subscribe", st.TokenCAT, devAddr(kAP2), units(700_000)))
				return "mint succeeded (inside the 1,000,000/day cap)", "", err
			},
		},
		{
			name: "stolen redeemer key redirects a redemption", modeled: "audit FIND-015 (beneficiary is a call argument)",
			action: "ap1 deposits 50,000 CAT28 to redeem; REDEEMER_ROLE key redeems it naming ap2",
			expect: []string{"redeem-attribution"},
			run: func(d *Drill) (string, string, error) {
				if err := d.send(kAP1, st.TokenCAT, chain.Pack("transfer", st.IssuanceManager, units(50_000))); err != nil {
					return "", "", err
				}
				err := d.send(kRedeemer, st.IssuanceManager, chain.Pack("redeem", st.TokenCAT, devAddr(kAP2), units(50_000)))
				return "burn succeeded; the off-chain payout would go to ap2", "", err
			},
		},
		{
			name: "stolen compliance key whitelists an attacker", modeled: "first half of a mint-to-attacker chain",
			action: "WHITELIST_ADMIN_ROLE key whitelists an address with no KYC record",
			expect: []string{"whitelist-without-kyc"},
			run: func(d *Drill) (string, string, error) {
				err := d.send(kCompliance, st.IssuanceManager, chain.Pack("addToWhitelist", attacker))
				return "attacker is now a legal mint target and redemption beneficiary", "", err
			},
		},
		{
			name: "stolen NAV key walks the price", modeled: "upstream §6.3: ±10%/h is 'enough time to detect it' only if something detects it",
			action: "NAV signer pushes +9.5% one hour after the last push (inside the contract's 10% band)",
			expect: []string{"nav-divergence"},
			run: func(d *Drill) (string, string, error) {
				t := d.now().Add(61 * time.Minute)
				ref, _, _ := d.book.ReferenceNAV(st.TokenCAT)
				up := new(big.Int).Div(new(big.Int).Mul(ref, big.NewInt(10950)), big.NewInt(10000))
				err := d.pushNAV(st.NavCAT, st.TokenCAT, up.Int64(), t)
				return "contract accepted the push", "next push the contract allows is 60 min later", err
			},
		},
		{
			name: "stolen NAV key widens the staleness window, then pushes stop", modeled: "D-22: setStalenessThreshold blinds isFresh() only",
			action: "NAV signer sets the staleness threshold to 30 days; no push for Friday's cut-off",
			expect: []string{"config-change", "nav-push-missed"},
			manual: true,
			run: func(d *Drill) (string, string, error) {
				if err := d.send(kNAV, st.NavCAT, chain.Pack("setStalenessThreshold", big.NewInt(30*86400))); err != nil {
					return "", "", err
				}
				return "isFresh() now reads true for 30 days", "", nil
			},
		},
		{
			name: "governance key proposes a minter for an attacker", modeled: "StablR, May 2026 (one signer -> admin takeover -> mint)",
			action: "PROPOSER key schedules token.grantRole(MINTER_ROLE, attacker) through the 48 h timelock",
			expect: []string{"timelock-privileged-scheduled"},
			run: func(d *Drill) (string, string, error) {
				data := chain.Pack("grantRole", chain.Role("MINTER_ROLE"), attacker)
				err := timelockCall(st.TokenCAT, data, "s6")
				return "proposal queued", "48 h until anyone can execute it", err
			},
		},
		{
			name: "governance key proposes an upgrade", modeled: "upstream §7.2: admin compromise is unbounded, the delay is the only brake",
			action: "PROPOSER key schedules IssuanceManager.upgradeToAndCall(attacker contract)",
			expect: []string{"timelock-privileged-scheduled"},
			run: func(d *Drill) (string, string, error) {
				err := timelockCall(st.IssuanceManager, chain.Pack("upgradeToAndCall", attacker, []byte{}), "s7")
				return "proposal queued", "48 h until anyone can execute it", err
			},
		},
		{
			name: "stolen keeper key unlists a sanctioned address", modeled: "upstream §6.3 SANCTIONS_UPDATER_ROLE row (evasion)",
			action: "keeper hot wallet removes an OFAC-listed Lazarus address from the mirror",
			expect: []string{"sanctions-unlisted"},
			run: func(d *Drill) (string, string, error) {
				err := d.send(kKeeper, st.SanctionsMirror, chain.Pack("removeFromSanctionsList", []common.Address{d.listedNotProbe()}))
				return "the address can receive and move bond tokens again", "", err
			},
		},
		{
			name: "compliance admin grants itself the updater role", modeled: "upstream §18 #9 ('worth an alerting rule')",
			action: "mirror DEFAULT_ADMIN_ROLE grants SANCTIONS_UPDATER_ROLE to itself",
			expect: []string{"role-drift"},
			run: func(d *Drill) (string, string, error) {
				err := d.send(kCompliance, st.SanctionsMirror, chain.Pack("grantRole", chain.Role("SANCTIONS_UPDATER_ROLE"), devAddr(kCompliance)))
				return "admin can now write the sanctions list directly", "", err
			},
		},
		{
			name: "stolen subscriber key mints a small amount", modeled: "a mint sized to hide in normal volume",
			action: "SUBSCRIBER_ROLE key mints 1,000 CAT28 (0.1% of the daily cap) with no settled order",
			expect: []string{"mint-without-settlement", "supply-exceeds-custody"},
			run: func(d *Drill) (string, string, error) {
				err := d.send(kSubscriber, st.IssuanceManager, chain.Pack("subscribe", st.TokenCAT, devAddr(kAP1), units(1_000)))
				return "mint succeeded", "", err
			},
		},
		{
			name: "governance key hides a grant in a batch", modeled: "scheduleBatch: the privileged call is not the first in the batch",
			action: "PROPOSER key schedules [setDailyCap-like no-op, grantRole(MINTER_ROLE, attacker)] in one scheduleBatch",
			expect: []string{"timelock-scheduled", "timelock-privileged-scheduled"},
			run: func(d *Drill) (string, string, error) {
				harmless := chain.Pack("transfer", devAddr(kOps), big.NewInt(0))
				grant := chain.Pack("grantRole", chain.Role("MINTER_ROLE"), attacker)
				err := d.send(kGovernance, st.Timelock, chain.Pack("scheduleBatch",
					[]common.Address{st.TokenCAT, st.TokenCITI}, []*big.Int{big.NewInt(0), big.NewInt(0)}, [][]byte{harmless, grant},
					[32]byte{}, crypto.Keccak256Hash([]byte("batch")), big.NewInt(int64((48*time.Hour).Seconds()))))
				return "batch queued", "48 h until anyone can execute it", err
			},
		},
		{
			name: "truth endpoint down during a stolen-key mint", modeled: "an outage of the off-chain records must not silence the chain-only rules",
			action:    "settled-orders endpoint returns errors; SUBSCRIBER_ROLE key mints 700,000; PROPOSER key schedules grantRole(MINTER_ROLE, attacker)",
			expect:    []string{"truth-unavailable", "mint-unverified", "timelock-privileged-scheduled"},
			truthDown: true,
			run: func(d *Drill) (string, string, error) {
				if err := d.send(kSubscriber, st.IssuanceManager, chain.Pack("subscribe", st.TokenCAT, devAddr(kAP2), units(700_000))); err != nil {
					return "", "", err
				}
				err := timelockCall(st.TokenCAT, chain.Pack("grantRole", chain.Role("MINTER_ROLE"), attacker), "down")
				return "both succeeded", "", err
			},
		},
		{
			name: "records come back after the outage", modeled: "an unverified mint must not stay unverified",
			action: "settled-orders endpoint fails; SUBSCRIBER_ROLE key mints 700,000; the endpoint recovers",
			expect: []string{"truth-unavailable", "mint-unverified", "mint-without-settlement", "supply-exceeds-custody"},
			manual: true,
		},
		{
			name: "watchtower down while a key is used", modeled: "a restart must not skip what happened while it was down",
			action: "watchtower stops; SUBSCRIBER_ROLE key mints 700,000 and the PROPOSER key schedules a grant; watchtower restarts from its saved cursor",
			expect: []string{"mint-without-settlement", "timelock-privileged-scheduled"},
			manual: true,
		},
		{
			name: "new series deployed through the timelock", modeled: "upstream §13.6: each series adds a token, feed and forwarder to watch",
			action: "governance deploys a third series through the 48 h timelock; then SUBSCRIBER_ROLE key mints on it with no settled order",
			expect: []string{"timelock-scheduled", "series-deployed", "mint-without-settlement", "custody-unknown", "nav-unreadable"},
			manual: true,
		},
		{
			name: "NAV pusher dies after Friday", modeled: "upstream §11.4 ('page on the magnitude, not on the bool')",
			action: "Friday's NAV is pushed, then nothing; time runs hour by hour to Monday night",
			expect: []string{"nav-push-missed"},
			manual: true,
		},
		{
			name: "holiday list runs out", modeled: "a calendar that silently assumes 'trading day' would page on holidays or miss real gaps",
			action: "chain time reaches 2027-01-02, past the last published SIFMA date, with no NAV pushed since 4 Dec",
			expect: []string{"calendar-not-covered", "nav-push-missed"},
			manual: true,
		},
	}
}

// listedNotProbe is an OFAC-listed address other than the probe, so the
// scenario tests the event rule, not the probe read-back.
func (d *Drill) listedNotProbe() common.Address {
	for _, a := range d.list.Addrs {
		if a != seedSanctioned {
			return a
		}
	}
	return common.Address{}
}

var seedSanctioned = common.HexToAddress("0x098B716B8Aaf21512996dC57EB0615e2383E2f96")

// lastSent is when the most recent drill transaction was accepted (mined).
func (d *Drill) lastSent() time.Time {
	var t time.Time
	for _, s := range d.s {
		if s.LastSent.After(t) {
			t = s.LastSent
		}
	}
	return t
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func (d *Drill) attacks() ([]AttackResult, error) {
	var out []AttackResult
	for _, sc := range d.scenarios() {
		if err := d.reset(); err != nil {
			return nil, err
		}
		var r AttackResult
		var err error
		if sc.manual {
			r, err = d.runManual(sc)
		} else {
			r, err = d.runLive(sc)
		}
		if err != nil {
			r.Error = err.Error()
		}
		r.Name, r.Modeled, r.Action, r.Expect, r.Manual = sc.name, sc.modeled, sc.action, sc.expect, sc.manual
		for _, a := range r.Alerts {
			if !contains(r.Fired, a.Rule) {
				r.Fired = append(r.Fired, a.Rule)
			}
			if !contains(sc.expect, a.Rule) {
				r.Unexpected = append(r.Unexpected, a)
			}
		}
		r.Detected = true
		for _, e := range sc.expect {
			if !contains(r.Fired, e) {
				r.Detected = false
			}
		}
		log.Printf("attack: %-58s detected=%v latency=%dms fired=%v", sc.name, r.Detected, r.LatencyMs, r.Fired)
		out = append(out, r)
	}
	return out, nil
}

// runLive runs the watchtower on its normal poll loop and measures wall-clock
// time from the attacking transaction being mined to the first alert.
func (d *Drill) runLive(sc scenario) (AttackResult, error) {
	mem := alert.NewMemory()
	d.truthDown = sc.truthDown
	defer func() { d.truthDown = false }()
	eng := d.engine(mem)
	if err := eng.Bootstrap(d.ctx); err != nil {
		return AttackResult{}, err
	}
	ctx, cancel := context.WithCancel(d.ctx)
	done := make(chan struct{})
	go func() { _ = eng.Run(ctx); close(done) }()
	time.Sleep(500 * time.Millisecond) // let the loop settle on the current head

	onChain, headroom, err := sc.run(d)
	mined := d.lastSent()
	r := AttackResult{OnChain: onChain, Headroom: headroom}
	if err != nil {
		cancel()
		<-done
		return r, err
	}
	first, ok := mem.Wait(10*time.Second, func(a alert.Alert) bool { return contains(sc.expect, a.Rule) && !a.DetectedAt.Before(mined) })
	if ok {
		r.LatencyMs = first.DetectedAt.Sub(mined).Milliseconds()
		if r.LatencyMs < 0 {
			r.LatencyMs = 0
		}
	}
	// Wait for the rest of the expected rules: periodic checks fire on the
	// next poll, the role and probe audit every 30 polls (7.5 s here).
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		all := true
		for _, e := range sc.expect {
			if !mem.Has(e) {
				all = false
			}
		}
		if all {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second) // and anything unexpected that follows
	cancel()
	<-done
	r.Alerts = mem.Snapshot()
	return r, nil
}

// runManual covers scenarios that are about time passing, not a single
// transaction: it moves chain time and polls the engine step by step.
func (d *Drill) runManual(sc scenario) (AttackResult, error) {
	mem := alert.NewMemory()
	eng := d.engine(mem)
	if err := eng.Bootstrap(d.ctx); err != nil {
		return AttackResult{}, err
	}
	r := AttackResult{}
	poll := func(t time.Time) error {
		if err := d.mineAt(t); err != nil {
			return err
		}
		return eng.Poll(d.ctx)
	}
	// Base chain time is Thursday 3 Dec 2026, ~19:00 ET.
	fri := time.Date(2026, 12, 4, 0, 0, 0, 0, ny)
	firstAt := func(rule string) *alert.Alert {
		for _, a := range mem.Snapshot() {
			if a.Rule == rule {
				return &a
			}
		}
		return nil
	}
	switch sc.name {
	case "stolen NAV key widens the staleness window, then pushes stop":
		onChain, _, err := sc.run(d)
		if err != nil {
			return r, err
		}
		r.OnChain = onChain
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		for h := fri.Add(10 * time.Hour); !h.After(fri.Add(21 * time.Hour)); h = h.Add(30 * time.Minute) {
			if err := poll(h); err != nil {
				return r, err
			}
		}
		if a := firstAt("nav-push-missed"); a != nil {
			r.Headroom = "paged at " + a.ChainTime.In(ny).Format("Mon 15:04 MST") + " for the Fri 17:00 cut-off (grace 3 h), isFresh() still true"
		}
	case "NAV pusher dies after Friday":
		// Friday's push happens on time.
		ref, _, _ := d.book.ReferenceNAV(d.st.TokenCAT)
		if err := d.pushNAV(d.st.NavCAT, d.st.TokenCAT, ref.Int64(), fri.Add(18*time.Hour)); err != nil {
			return r, err
		}
		ref2, _, _ := d.book.ReferenceNAV(d.st.TokenCITI)
		if err := d.pushNAV(d.st.NavCITI, d.st.TokenCITI, ref2.Int64(), fri.Add(18*time.Hour+time.Second)); err != nil {
			return r, err
		}
		r.OnChain = "Friday pushed; no push Monday"
		weekendPolls := 0
		for h := fri.Add(19 * time.Hour); !h.After(fri.Add(3*24*time.Hour + 23*time.Hour)); h = h.Add(time.Hour) {
			if err := poll(h); err != nil {
				return r, err
			}
			if wd := h.Weekday(); wd == time.Saturday || wd == time.Sunday {
				weekendPolls++
			}
		}
		if a := firstAt("nav-push-missed"); a != nil {
			r.Headroom = fmt.Sprintf("0 pages in %d weekend hourly polls; paged %s for the Mon 17:00 cut-off",
				weekendPolls, a.ChainTime.In(ny).Format("Mon 15:04 MST"))
		}
	case "records come back after the outage":
		d.truthDown = true
		defer func() { d.truthDown = false }()
		if err := d.at(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		if err := d.send(kSubscriber, d.st.IssuanceManager, chain.Pack("subscribe", d.st.TokenCAT, devAddr(kAP2), units(700_000))); err != nil {
			return r, err
		}
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		d.truthDown = false
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		r.OnChain = "mint succeeded during the outage"
		if firstAt("mint-without-settlement") != nil {
			r.Headroom = "unverified during the outage, critical on the first poll after recovery"
		}
	case "watchtower down while a key is used":
		state := filepath.Join(os.TempDir(), fmt.Sprintf("iw-cursor-%d.json", time.Now().UnixNano()))
		defer os.Remove(state)
		cfg := *d.cfg
		cfg.StatePath = state
		first := d.withOFAC(rules.New(&cfg, d.dial(), d.truthFn(), d.cal, mem))
		if err := first.Bootstrap(d.ctx); err != nil {
			return r, err
		}
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		// The first instance is gone. Two hours of chain activity pass.
		if err := d.at(d.now().Add(time.Hour)); err != nil {
			return r, err
		}
		if err := d.send(kSubscriber, d.st.IssuanceManager, chain.Pack("subscribe", d.st.TokenCAT, devAddr(kAP2), units(700_000))); err != nil {
			return r, err
		}
		data := chain.Pack("grantRole", chain.Role("MINTER_ROLE"), devAddr(kAttacker))
		if err := d.send(kGovernance, d.st.Timelock, chain.Pack("schedule", d.st.TokenCAT, big.NewInt(0), data,
			[32]byte{}, crypto.Keccak256Hash([]byte("while-down")), big.NewInt(int64((48*time.Hour).Seconds())))); err != nil {
			return r, err
		}
		if err := d.mineAt(d.now().Add(time.Hour)); err != nil {
			return r, err
		}
		r.OnChain = "mint and proposal landed while no watchtower ran"
		second := d.withOFAC(rules.New(&cfg, d.dial(), d.truthFn(), d.cal, mem))
		if err := second.Bootstrap(d.ctx); err != nil {
			return r, err
		}
		if a := firstAt("mint-without-settlement"); a != nil {
			r.Headroom = "paged by the restarted instance's start-up scan, for a mint at " + a.ChainTime.In(ny).Format("Mon 15:04 MST")
		}
	case "new series deployed through the timelock":
		// Friday's NAV goes out on time, so the 48 h wait pages nothing else.
		for i, f := range []struct{ feed, tok common.Address }{{d.st.NavCAT, d.st.TokenCAT}, {d.st.NavCITI, d.st.TokenCITI}} {
			ref, _, _ := d.book.ReferenceNAV(f.tok)
			if err := d.pushNAV(f.feed, f.tok, ref.Int64(), fri.Add(18*time.Hour+time.Duration(i)*time.Second)); err != nil {
				return r, err
			}
		}
		isin := "US037833EB24"
		maturity := big.NewInt(time.Date(2030, 5, 11, 0, 0, 0, 0, time.UTC).Unix())
		data := chain.Pack("deployToken", "Drill series 4% 2030", "037833EB2", isin, maturity, devAddr(kOps), d.st.IssuanceManager, devAddr(kNAV))
		salt := crypto.Keccak256Hash([]byte("series-3"))
		if err := d.send(kGovernance, d.st.Timelock, chain.Pack("schedule", d.st.Factory, big.NewInt(0), data,
			[32]byte{}, salt, big.NewInt(int64((48*time.Hour).Seconds())))); err != nil {
			return r, err
		}
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		if err := d.at(d.now().Add(48*time.Hour + time.Minute)); err != nil {
			return r, err
		}
		if err := d.send(kAP1, d.st.Timelock, chain.Pack("execute", d.st.Factory, big.NewInt(0), data, [32]byte{}, salt)); err != nil {
			return r, fmt.Errorf("execute deployToken: %w", err)
		}
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		tok := common.Address{}
		for _, a := range mem.Snapshot() {
			if a.Rule == "series-deployed" {
				tok = common.HexToAddress(a.Fields["token"])
			}
		}
		if tok == (common.Address{}) {
			return r, fmt.Errorf("series-deployed did not fire")
		}
		if err := d.at(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		if err := d.send(kSubscriber, d.st.IssuanceManager, chain.Pack("subscribe", tok, devAddr(kAP1), units(50_000))); err != nil {
			return r, fmt.Errorf("mint on new series: %w", err)
		}
		if err := poll(d.now().Add(time.Minute)); err != nil {
			return r, err
		}
		r.OnChain = "series deployed after 48 h; unbacked mint on it succeeded"
	case "holiday list runs out":
		r.OnChain = "no chain change"
		if err := poll(time.Date(2027, 1, 2, 12, 0, 0, 0, ny)); err != nil {
			return r, err
		}
	}
	r.Alerts = mem.Snapshot()
	return r, nil
}

// ---------------------------------------------------------------- summary

type Results struct {
	Stack        Stack             `json:"stack"`
	SDNPublished string            `json:"sdn_published"`
	SDNEVMAddrs  int               `json:"sdn_evm_addresses"`
	Replay       *ReplayResult     `json:"replay,omitempty"`
	Attacks      []AttackResult    `json:"attacks,omitempty"`
	Keeper       []KeeperResult    `json:"keeper,omitempty"`
	Standalone   *StandaloneResult `json:"standalone,omitempty"`
}

func printSummary(r Results) {
	fmt.Println()
	if r.Replay != nil {
		fmt.Printf("Normal operations %s .. %s: %d hourly polls (%d on non-trading days), %d trading days, %d NAV pushes, %d subscriptions, %d redemptions, %d onboarding -> %d alerts\n",
			r.Replay.From[:10], r.Replay.To[:10], r.Replay.HourlyPolls, r.Replay.NonTradingPolls, r.Replay.TradingDays,
			r.Replay.NAVPushes, r.Replay.Subscriptions, r.Replay.Redemptions, r.Replay.Onboardings, len(r.Replay.Alerts))
		for _, a := range r.Replay.Alerts {
			fmt.Printf("  FALSE POSITIVE %s: %s\n", a.Rule, a.Summary)
		}
	}
	if len(r.Attacks) > 0 {
		fmt.Println("\n| Scenario | Detected | Rules | Latency | Headroom |")
		fmt.Println("|---|---|---|---|---|")
		lat := []int64{}
		for _, a := range r.Attacks {
			l := "-"
			if a.Detected && !a.Manual {
				l = fmt.Sprintf("%d ms", a.LatencyMs)
				lat = append(lat, a.LatencyMs)
			}
			fmt.Printf("| %s | %v | %v | %s | %s |\n", a.Name, a.Detected, a.Fired, l, a.Headroom)
			for _, u := range a.Unexpected {
				fmt.Printf("|  ↳ extra alert | | %s | | %s |\n", u.Rule, u.Summary)
			}
			if a.Error != "" {
				fmt.Printf("|  ↳ ERROR | | | | %s |\n", a.Error)
			}
		}
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		if len(lat) > 0 {
			fmt.Printf("\nlive scenarios: every first alert within %d ms of the transaction being mined (poll interval 250 ms, Anvil instant mining)\n", lat[len(lat)-1])
		}
	}
	if len(r.Keeper) > 0 {
		fmt.Println("\n| Keeper case | Outcome | Writes | Mirror after | Watchtower |")
		fmt.Println("|---|---|---|---|---|")
		for _, k := range r.Keeper {
			rules := map[string]int{}
			for _, a := range k.Watchtower {
				rules[a.Rule]++
			}
			fmt.Printf("| %s | %s | %d | %s | %v |\n", k.Name, k.Outcome, k.Writes, k.MirrorCheck, rules)
		}
	}
}
