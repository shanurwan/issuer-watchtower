// Package rules turns chain events and state into alerts.
//
// Every rule exists because a control in the issuer's design depends on
// something watching it: the contracts make a compromise slow or bounded,
// and the watchtower is what turns "slow" into "caught".
package rules

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/shanurwan/issuer-watchtower/internal/alert"
	"github.com/shanurwan/issuer-watchtower/internal/calendar"
	"github.com/shanurwan/issuer-watchtower/internal/chain"
	"github.com/shanurwan/issuer-watchtower/internal/ofac"
	"github.com/shanurwan/issuer-watchtower/internal/offchain"
)

type deposit struct {
	From   common.Address
	Amount *big.Int
	Tx     common.Hash
}

type pendingOp struct {
	ID     [32]byte
	Index  uint64
	Target common.Address
	Fn     string
	Args   string
	ETA    time.Time
	Priv   bool
	warned bool
}

type Engine struct {
	cfg   *Config
	c     *chain.Client
	truth func() (offchain.Truth, error)
	cal   *calendar.Calendar
	sink  alert.Sink

	next     uint64 // next block to scan
	polls    int
	holders  map[common.Address]map[[32]byte]map[common.Address]bool
	deposits map[common.Address][]*deposit // token -> unconsumed deposits to the IssuanceManager, in order
	matched  map[string]bool               // settled order refs already matched to a mint
	pending  map[string]*pendingOp         // scheduled timelock calls not yet executed or cancelled
	byID     map[[32]byte]string

	// truth for the current scan, fetched on first use
	cur      offchain.Truth
	truthErr error
	// checks that could not run while the truth was unavailable; they run,
	// and page if they fail, as soon as it is back
	unverified []func(offchain.Truth)
	// transactions that deployed a series in the current chunk
	deployTx map[common.Hash][]common.Address

	// OFAC, when set, is the watchtower's own copy of the SDN list, fetched
	// separately from the keeper's feed and the issuer backend.
	OFAC func() (*ofac.List, error)
}

func New(shared *Config, c *chain.Client, truth func() (offchain.Truth, error), cal *calendar.Calendar, sink alert.Sink) *Engine {
	cfg := *shared // the engine adds series it discovers; keep the caller's config as given
	cfg.Tokens = append([]Token(nil), shared.Tokens...)
	e := &Engine{
		cfg: &cfg, c: c, truth: truth, cal: cal, sink: sink,
		next:     cfg.StartBlock,
		holders:  map[common.Address]map[[32]byte]map[common.Address]bool{},
		deposits: map[common.Address][]*deposit{},
		matched:  map[string]bool{},
		pending:  map[string]*pendingOp{},
		byID:     map[[32]byte]string{},
	}
	for _, ev := range chain.ABI.Events {
		e.byID[ev.ID] = ev.Name
	}
	return e
}

type savedState struct {
	Next uint64 `json:"next_block"`
}

// saveCursor persists the scan position. A failure pages: without it, the
// next restart would replay the downtime quietly.
func (e *Engine) saveCursor() {
	if e.cfg.StatePath == "" {
		return
	}
	b, _ := json.Marshal(savedState{Next: e.next})
	tmp := e.cfg.StatePath + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, e.cfg.StatePath)
	}
	if err != nil {
		e.emit(alert.Alert{Rule: "watchtower-state-error", Severity: alert.Critical, ChainTime: time.Now().UTC(),
			Summary: "cannot save the block cursor; a restart would skip what happens meanwhile: " + err.Error(),
			Fields:  map[string]string{"subject": "cursor"}})
	}
}

// loadCursor: a missing file is a first start; an unreadable or corrupt one
// is an error, because treating it as a first start would hide the downtime.
func (e *Engine) loadCursor() (uint64, bool, error) {
	if e.cfg.StatePath == "" {
		return 0, false, nil
	}
	b, err := os.ReadFile(e.cfg.StatePath)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var s savedState
	if err := json.Unmarshal(b, &s); err != nil {
		return 0, false, fmt.Errorf("cursor file %s is corrupt: %w", e.cfg.StatePath, err)
	}
	return s.Next, true, nil
}

// safeHead returns the newest block deep enough to scan, and the head's time.
func (e *Engine) safeHead(ctx context.Context) (uint64, time.Time, error) {
	head, now, err := e.c.Head(ctx)
	if err != nil {
		return 0, now, err
	}
	if e.cfg.MaxHeadAge > 0 && time.Since(now) > e.cfg.MaxHeadAge {
		e.emit(alert.Alert{Rule: "rpc-stale", Severity: alert.Critical, ChainTime: now,
			Summary: fmt.Sprintf("newest block is %s old; every time-based rule is frozen", time.Since(now).Round(time.Second)),
			Fields:  map[string]string{"subject": "head"}})
	}
	if head < e.cfg.Confirmations {
		return 0, now, nil
	}
	return head - e.cfg.Confirmations, now, nil
}

// Bootstrap rebuilds state from history. Blocks before the saved cursor are
// replayed quietly (a previous run already checked them); blocks after it,
// which landed while the watchtower was down, are checked and page like live
// ones. With no saved cursor all history is quiet, and the standing state
// pages instead: role holders the matrix does not allow, and every
// privileged timelock call still pending.
func (e *Engine) Bootstrap(ctx context.Context) error {
	head, now, err := e.safeHead(ctx)
	if err != nil {
		return err
	}
	cursor, resumed, err := e.loadCursor()
	if err != nil {
		return err
	}
	if !resumed || cursor > head+1 {
		cursor = head + 1
	}
	if cursor > e.next {
		if err := e.scan(ctx, e.next, cursor-1, true); err != nil {
			return err
		}
	}
	e.next = cursor
	e.diffHolders(now)
	if !resumed {
		for _, op := range e.sortedPending() {
			if op.Priv {
				e.emitPending(op, now, "pending at startup: ")
			}
		}
	}
	if err := e.scan(ctx, e.next, head, false); err != nil {
		return err
	}
	e.saveCursor()
	if err := e.Audit(ctx); err != nil {
		// an RPC hiccup in the first audit should not stop the watchtower
		e.emit(alert.Alert{Rule: "watchtower-error", Severity: alert.High, Summary: "start-up audit: " + err.Error(),
			Fields: map[string]string{"subject": err.Error()}})
	}
	return nil
}

// Poll scans new blocks and runs the periodic checks once.
func (e *Engine) Poll(ctx context.Context) error {
	head, now, err := e.safeHead(ctx)
	if err != nil {
		return err
	}
	var errs []error
	if err := e.scan(ctx, e.next, head, false); err != nil {
		errs = append(errs, err) // the state checks below do not depend on the log scan
	} else {
		e.saveCursor()
	}
	e.polls++
	if e.polls%e.cfg.AuditEvery == 0 {
		errs = append(errs, e.Audit(ctx))
	}
	e.timelockETAs(now)
	errs = append(errs, e.periodic(ctx, now))
	return errors.Join(errs...)
}

func (e *Engine) Run(ctx context.Context) error {
	if err := e.Bootstrap(ctx); err != nil {
		return err
	}
	t := time.NewTicker(e.cfg.Poll)
	defer t.Stop()
	for {
		if err := e.Poll(ctx); err != nil && ctx.Err() == nil {
			e.emit(alert.Alert{Rule: "watchtower-error", Severity: alert.High, Summary: err.Error(),
				Fields: map[string]string{"subject": err.Error()}})
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (e *Engine) emit(a alert.Alert) {
	a.DetectedAt = time.Now().UTC()
	if a.Fields == nil {
		a.Fields = map[string]string{}
	}
	e.sink.Emit(a)
}

// getTruth fetches the off-chain truth once per scan. When it is unavailable,
// the rules that need it page "unverified" instead of passing silently, and
// the chain-only rules keep running.
func (e *Engine) getTruth() (offchain.Truth, bool) {
	if e.cur == nil && e.truthErr == nil {
		e.cur, e.truthErr = e.truth()
		if e.truthErr == nil && len(e.unverified) > 0 {
			q := e.unverified
			e.unverified = nil
			for _, check := range q {
				check(e.cur)
			}
		}
		if e.truthErr != nil {
			e.emit(alert.Alert{Rule: "truth-unavailable", Severity: alert.High, ChainTime: time.Now().UTC(),
				Summary: "off-chain truth unavailable: " + e.truthErr.Error(),
				Fields:  map[string]string{"subject": "truth"}})
		}
	}
	return e.cur, e.truthErr == nil
}

func (e *Engine) scan(ctx context.Context, from, to uint64, quiet bool) error {
	const chunk = 2000
	e.cur, e.truthErr = nil, nil
	for lo := from; lo <= to; lo += chunk {
		hi := min(lo+chunk-1, to)
		// New series first, so their own events in this chunk (role grants
		// in the deployment transaction, the first deposits) are read too.
		e.deployTx = map[common.Hash][]common.Address{}
		if err := e.discoverSeries(ctx, lo, hi, quiet); err != nil {
			return err
		}
		logs, err := e.c.Logs(ctx, lo, hi, e.cfg.Watched())
		if err != nil {
			return err
		}
		// Fetch every block time first, so a failure cannot leave a chunk
		// half applied and then applied twice on the retry.
		times := map[uint64]time.Time{}
		for _, l := range logs {
			if _, ok := times[l.BlockNumber]; !ok {
				if times[l.BlockNumber], err = e.c.BlockTime(ctx, l.BlockNumber); err != nil {
					return err
				}
			}
		}
		// Which transactions went through the IssuanceManager or the timelock:
		// a mint without Subscribed, or an upgrade without CallExecuted, in the
		// same transaction did not take the designed path.
		subscribedTx, timelockTx := map[common.Hash]bool{}, map[common.Hash]bool{}
		for _, l := range logs {
			if len(l.Topics) == 0 {
				continue
			}
			switch e.byID[l.Topics[0]] {
			case "Subscribed":
				subscribedTx[l.TxHash] = true
			case "CallExecuted":
				timelockTx[l.TxHash] = true
			}
		}
		for _, l := range logs {
			if len(l.Topics) == 0 {
				continue
			}
			// A deployment transaction grants, sets up and hands over roles
			// on the new contracts; it is judged by its end state below.
			_, deploying := e.deployTx[l.TxHash]
			e.handle(l, times[l.BlockNumber], quiet || deploying, subscribedTx[l.TxHash], timelockTx[l.TxHash])
		}
		if !quiet {
			for _, contracts := range e.deployTx {
				set := map[common.Address]bool{}
				for _, c := range contracts {
					set[c] = true
				}
				e.diffHoldersOf(set, time.Now().UTC())
			}
		}
		e.next = hi + 1
	}
	return nil
}

func (e *Engine) discoverSeries(ctx context.Context, lo, hi uint64, quiet bool) error {
	if e.cfg.Factory == (common.Address{}) {
		return nil
	}
	logs, err := e.c.Logs(ctx, lo, hi, []common.Address{e.cfg.Factory})
	if err != nil {
		return err
	}
	for _, l := range logs {
		if len(l.Topics) == 0 || e.byID[l.Topics[0]] != "TokenDeployed" {
			continue
		}
		bt, err := e.c.BlockTime(ctx, l.BlockNumber)
		if err != nil {
			return err
		}
		e.handle(l, bt, quiet, false, false)
		if t, ok := e.cfg.TokenByAddr(addrTopic(l.Topics[1])); ok {
			e.deployTx[l.TxHash] = []common.Address{t.Token, t.NAV, t.Forwarder}
		}
	}
	return nil
}

func addrTopic(h common.Hash) common.Address { return common.BytesToAddress(h.Bytes()) }

func (e *Engine) at(l types.Log, bt time.Time, rule string, sev alert.Severity, summary string, f map[string]string) alert.Alert {
	return alert.Alert{Rule: rule, Severity: sev, Summary: summary, Fields: f,
		Block: l.BlockNumber, TxHash: l.TxHash.Hex(), ChainTime: bt}
}

// secs converts a uint256 number of seconds, saturating instead of wrapping.
func secs(v *big.Int) time.Duration {
	const ceiling = int64(100 * 365 * 24 * 3600)
	if !v.IsInt64() || v.Int64() > ceiling {
		return time.Duration(ceiling) * time.Second
	}
	return time.Duration(v.Int64()) * time.Second
}

func (e *Engine) handle(l types.Log, bt time.Time, quiet, viaSubscribe, viaTimelock bool) {
	name := e.byID[l.Topics[0]]
	if name == "" {
		return
	}
	ev := chain.ABI.Events[name]
	vals := map[string]any{}
	if err := ev.Inputs.UnpackIntoMap(vals, l.Data); err != nil {
		return
	}
	who := e.cfg.NameOf
	kind := e.cfg.Kind(l.Address)
	topic := func(i int) common.Hash {
		if i < len(l.Topics) {
			return l.Topics[i]
		}
		return common.Hash{}
	}

	switch name {
	case "TokenDeployed":
		// A new series is watched from the block it appears in.
		if l.Address != e.cfg.Factory {
			return
		}
		tok, nav := addrTopic(topic(1)), addrTopic(topic(2))
		if _, ok := e.cfg.TokenByAddr(tok); ok {
			return
		}
		isin, _ := vals["isin"].(string)
		fwd, _ := vals["forwarder"].(common.Address)
		e.cfg.Tokens = append(e.cfg.Tokens, Token{Symbol: isin, ISIN: isin, Token: tok, NAV: nav, Forwarder: fwd})
		if !quiet {
			e.emit(e.at(l, bt, "series-deployed", alert.High, "new series "+isin+" deployed; now watched",
				map[string]string{"token": tok.Hex(), "nav": nav.Hex(), "subject": tok.Hex()}))
		}

	case "RoleGranted", "RoleRevoked":
		role := [32]byte(topic(1))
		acct := addrTopic(topic(2))
		set := e.roleSet(l.Address, role)
		if name == "RoleGranted" {
			set[acct] = true
		} else {
			delete(set, acct)
		}
		if quiet {
			return
		}
		rn := chain.RoleName(role)
		allowed, inMatrix := e.allowed(kind, rn)
		f := map[string]string{"contract": who(l.Address), "role": rn, "account": who(acct),
			"sender": who(addrTopic(topic(3))), "subject": who(l.Address) + "/" + rn + "/" + acct.Hex()}
		switch {
		case name == "RoleGranted" && (!inMatrix || !allowed[acct]):
			e.emit(e.at(l, bt, "role-drift", alert.Critical,
				fmt.Sprintf("%s granted to %s on %s, which the role matrix does not allow", rn, who(acct), who(l.Address)), f))
		case name == "RoleRevoked" && allowed[acct]:
			e.emit(e.at(l, bt, "role-holder-removed", alert.High,
				fmt.Sprintf("%s revoked from its designated holder %s on %s", rn, who(acct), who(l.Address)), f))
		}

	case "OwnershipTransferStarted", "OwnershipTransferred":
		if quiet {
			return
		}
		newOwner := addrTopic(topic(2))
		if name == "OwnershipTransferStarted" && newOwner == (common.Address{}) {
			return // a cancelled pending transfer
		}
		want, ok := e.cfg.Owners[kind]
		wantAddr, _ := e.cfg.Resolve(want)
		if ok && newOwner != wantAddr {
			e.emit(e.at(l, bt, "owner-drift", alert.Critical,
				fmt.Sprintf("%s on %s moving to %s; expected %s", name, who(l.Address), who(newOwner), want),
				map[string]string{"contract": who(l.Address), "new_owner": who(newOwner), "subject": who(l.Address)}))
		}

	case "CallScheduled":
		target := vals["target"].(common.Address)
		data := vals["data"].([]byte)
		delay := secs(vals["delay"].(*big.Int))
		sel := ""
		if len(data) >= 4 {
			sel = "0x" + hex.EncodeToString(data[:4])
		}
		fn, privileged := e.cfg.PrivilegedSelectors[sel]
		if fn == "" {
			fn = sel
		}
		op := &pendingOp{ID: [32]byte(topic(1)), Index: topic(2).Big().Uint64(), Target: target, Fn: fn,
			Args: describeCall(e.cfg, fn, data), ETA: bt.Add(delay), Priv: privileged}
		e.pending[opKey(op.ID, op.Index)] = op
		if quiet {
			return
		}
		f := map[string]string{"target": who(target), "function": fn, "eta": op.ETA.Format(time.RFC3339),
			"delay": delay.String(), "subject": opKey(op.ID, op.Index)}
		if op.Args != "" {
			f["args"] = op.Args
		}
		sev, rule := alert.High, "timelock-scheduled"
		summary := fmt.Sprintf("timelock call %s on %s scheduled, executable %s", fn, who(target), op.ETA.Format(time.RFC3339))
		if privileged {
			sev, rule = alert.Critical, "timelock-privileged-scheduled"
		}
		if delay < e.cfg.MinTimelockDelay {
			sev, rule = alert.Critical, "timelock-short-delay"
			summary += " (delay below the production minimum)"
		}
		e.emit(e.at(l, bt, rule, sev, summary, f))

	case "CallExecuted":
		delete(e.pending, opKey([32]byte(topic(1)), topic(2).Big().Uint64()))

	case "Cancelled":
		id := [32]byte(topic(1))
		for k, op := range e.pending {
			if op.ID == id {
				delete(e.pending, k)
			}
		}

	case "MinDelayChange":
		if quiet {
			return
		}
		nd := secs(vals["newDuration"].(*big.Int))
		if nd < e.cfg.MinTimelockDelay {
			e.emit(e.at(l, bt, "timelock-short-delay", alert.Critical,
				fmt.Sprintf("timelock delay lowered to %s", nd), map[string]string{"subject": "min-delay"}))
		}

	case "Upgraded":
		if quiet {
			return
		}
		sev := alert.Critical
		s := "proxy implementation changed outside a timelock execution"
		if viaTimelock {
			sev, s = alert.High, "proxy implementation changed by a timelock execution"
		}
		e.emit(e.at(l, bt, "upgrade", sev, s, map[string]string{"contract": who(l.Address),
			"implementation": addrTopic(topic(1)).Hex(), "subject": who(l.Address)}))

	case "Transfer":
		from, to := addrTopic(topic(1)), addrTopic(topic(2))
		v, _ := vals["value"].(*big.Int)
		if v == nil {
			return
		}
		if to == e.cfg.IssuanceManager && from != (common.Address{}) {
			// Redemption is token-first: this transfer is the request (§2).
			e.deposits[l.Address] = append(e.deposits[l.Address], &deposit{From: from, Amount: new(big.Int).Set(v), Tx: l.TxHash})
		}
		if !quiet && from == (common.Address{}) && !viaSubscribe {
			e.emit(e.at(l, bt, "mint-outside-issuance", alert.Critical,
				"tokens minted without going through IssuanceManager.subscribe",
				map[string]string{"token": who(l.Address), "to": who(to), "amount": v.String(), "subject": fmt.Sprintf("%s/%d", l.TxHash.Hex(), l.Index)}))
		}

	case "Subscribed":
		token, rcpt := addrTopic(topic(1)), addrTopic(topic(2))
		amt := vals["amount"].(*big.Int)
		subject := fmt.Sprintf("%s/%d", l.TxHash.Hex(), l.Index)
		check := func(truth offchain.Truth) {
			if ref, ok := e.matchOrder(truth, token, rcpt, amt); ok {
				e.matched[ref] = true
				return
			}
			if quiet {
				return
			}
			e.emit(e.at(l, bt, "mint-without-settlement", alert.Critical,
				fmt.Sprintf("%s minted to %s with no broker-settled order behind it", fmtUnits(amt), who(rcpt)),
				map[string]string{"token": who(token), "recipient": who(rcpt), "amount": amt.String(), "subject": subject}))
		}
		truth, ok := e.getTruth()
		if !ok {
			// Re-checked, and matched, once the records are back; until then
			// it pages as unverified.
			e.unverified = append(e.unverified, check)
			if !quiet {
				e.emit(e.at(l, bt, "mint-unverified", alert.High,
					fmt.Sprintf("%s minted to %s; settled orders unavailable, re-checking when they are back", fmtUnits(amt), who(rcpt)),
					map[string]string{"token": who(token), "amount": amt.String(), "subject": subject}))
			}
			return
		}
		check(truth)

	case "Redeemed":
		// Each redemption must consume one deposit, from the beneficiary, of
		// exactly the redeemed amount: the backend keys a redemption on its
		// deposit transaction (§2, §9.2); the chain does not (FIND-015).
		token, ben := addrTopic(topic(1)), addrTopic(topic(2))
		amt := vals["amount"].(*big.Int)
		q := e.deposits[token]
		for i, d := range q {
			if d.From == ben && d.Amount.Cmp(amt) == 0 {
				e.deposits[token] = append(q[:i:i], q[i+1:]...)
				return
			}
		}
		if quiet {
			return
		}
		e.emit(e.at(l, bt, "redeem-attribution", alert.Critical,
			fmt.Sprintf("redemption of %s pays %s, who has no matching deposit", fmtUnits(amt), who(ben)),
			map[string]string{"token": who(token), "beneficiary": who(ben), "amount": amt.String(), "subject": fmt.Sprintf("%s/%d", l.TxHash.Hex(), l.Index)}))

	case "AddressWhitelisted":
		if quiet {
			return
		}
		a := addrTopic(topic(1))
		check := func(truth offchain.Truth) {
			if !truth.KYCApproved(a) {
				e.emit(e.at(l, bt, "whitelist-without-kyc", alert.Critical,
					fmt.Sprintf("%s whitelisted as an authorised participant with no KYC approval on record", who(a)),
					map[string]string{"account": who(a), "subject": a.Hex()}))
			}
		}
		truth, ok := e.getTruth()
		if !ok {
			e.unverified = append(e.unverified, check)
			e.emit(e.at(l, bt, "whitelist-unverified", alert.High, who(a)+" whitelisted; KYC records unavailable, re-checking when they are back",
				map[string]string{"account": who(a), "subject": a.Hex()}))
			return
		}
		check(truth)

	case "AddressRemovedFromWhitelist":
		if quiet {
			return
		}
		a := addrTopic(topic(1))
		e.emit(e.at(l, bt, "whitelist-removed", alert.High,
			who(a)+" removed from the authorised-participant whitelist; it can no longer subscribe or receive redemptions",
			map[string]string{"account": who(a), "subject": fmt.Sprintf("%s/%d", l.TxHash.Hex(), l.Index)}))

	case "DailyCapUpdated", "AnswerRangeUpdated", "StalenessThresholdUpdated", "Paused", "Unpaused",
		"DocumentUpdated", "DocumentRemoved":
		if quiet {
			return
		}
		e.emit(e.at(l, bt, "config-change", alert.High, name+" on "+who(l.Address),
			map[string]string{"contract": who(l.Address), "event": name,
				"subject": fmt.Sprintf("%s/%d/%s", l.TxHash.Hex(), l.Index, name)}))

	case "UpstreamOracleUpdated", "SanctionsListUpdated", "ForwardingOracleUpdated":
		if quiet {
			return
		}
		e.emit(e.at(l, bt, "oracle-repointed", alert.Critical, name+" on "+who(l.Address),
			map[string]string{"contract": who(l.Address), "subject": fmt.Sprintf("%s/%d", l.TxHash.Hex(), l.Index)}))

	case "AnswerUpdated", "EmergencyAnswerUpdated":
		if quiet {
			return
		}
		t, ok := e.cfg.TokenByNAV(l.Address)
		if !ok {
			return
		}
		answer := new(big.Int).SetBytes(topic(1).Bytes()) // positive: the feed's range check rejects <= 0
		f := map[string]string{"series": t.Symbol, "answer": answer.String(), "subject": l.TxHash.Hex()}
		if name == "EmergencyAnswerUpdated" {
			e.emit(e.at(l, bt, "nav-emergency-update", alert.High, "two-key emergency NAV update on "+t.Symbol, f))
		}
		check := func(truth offchain.Truth) {
			ref, refAt, ok := truth.ReferenceNAV(t.Token)
			if !ok || bt.Sub(refAt) > e.cfg.RefMaxAge {
				e.emit(e.at(l, bt, "nav-unverified", alert.High,
					"NAV pushed for "+t.Symbol+" with no reference price recent enough to check it against", f))
				return
			}
			bps := divergenceBps(answer, ref)
			f["reference"], f["reference_at"], f["divergence_bps"] = ref.String(), refAt.Format(time.RFC3339), fmt.Sprint(bps)
			if bps > e.cfg.NAVMaxDivergence {
				e.emit(e.at(l, bt, "nav-divergence", alert.Critical,
					fmt.Sprintf("%s NAV pushed at %s, %d bps from the reference %s", t.Symbol, fmtPrice(answer), bps, fmtPrice(ref)), f))
			}
		}
		truth, ok := e.getTruth()
		if !ok {
			e.unverified = append(e.unverified, check)
			e.emit(e.at(l, bt, "nav-unverified", alert.High, "NAV pushed for "+t.Symbol+"; reference prices unavailable, re-checking when they are back", f))
			return
		}
		check(truth)

	case "SanctionedAddressesRemoved", "SanctionedAddressesAdded":
		if quiet {
			return
		}
		listedFn, ok := e.ofacView()
		for _, a := range vals["addrs"].([]common.Address) {
			f := map[string]string{"address": a.Hex(), "subject": fmt.Sprintf("%s/%d/%s", l.TxHash.Hex(), l.Index, a.Hex())}
			if !ok {
				e.emit(e.at(l, bt, "sanctions-unverified", alert.High, a.Hex()+" changed on the mirror ("+name+"); OFAC view unavailable", f))
				continue
			}
			listed := listedFn(a)
			if name == "SanctionedAddressesRemoved" && listed {
				e.emit(e.at(l, bt, "sanctions-unlisted", alert.Critical,
					a.Hex()+" removed from the on-chain sanctions mirror while still on the OFAC SDN list", f))
			}
			if name == "SanctionedAddressesAdded" && !listed {
				// The mirror may also carry UN or EU designations (§5.6), so
				// this asks for the source; it is not an incident.
				e.emit(e.at(l, bt, "sanctions-non-ofac-add", alert.High,
					a.Hex()+" added to the mirror but not on the current OFAC SDN list; confirm the source list", f))
			}
		}
	}
}

// ofacView returns the watchtower's own OFAC list when configured, else the
// truth endpoint's. An empty list counts as unavailable: it fails closed
// instead of passing every removal.
func (e *Engine) ofacView() (func(common.Address) bool, bool) {
	if e.OFAC != nil {
		l, err := e.OFAC()
		if err != nil || l == nil || len(l.Addrs) == 0 {
			if err == nil {
				err = errors.New("empty list")
			}
			e.emit(alert.Alert{Rule: "ofac-unavailable", Severity: alert.High, ChainTime: time.Now().UTC(),
				Summary: "watchtower's own OFAC list unavailable: " + err.Error(), Fields: map[string]string{"subject": "ofac"}})
			return nil, false
		}
		return l.Has, true
	}
	truth, ok := e.getTruth()
	if !ok {
		return nil, false
	}
	return truth.OFACListed, true
}

func opKey(id [32]byte, index uint64) string {
	return hex.EncodeToString(id[:]) + fmt.Sprintf("/%d", index)
}

func (e *Engine) sortedPending() []*pendingOp {
	var ops []*pendingOp
	for _, op := range e.pending {
		ops = append(ops, op)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].ETA.Before(ops[j].ETA) })
	return ops
}

func (e *Engine) emitPending(op *pendingOp, now time.Time, prefix string) {
	f := map[string]string{"target": e.cfg.NameOf(op.Target), "function": op.Fn, "eta": op.ETA.Format(time.RFC3339),
		"subject": opKey(op.ID, op.Index) + prefix}
	if op.Args != "" {
		f["args"] = op.Args
	}
	e.emit(alert.Alert{Rule: "timelock-privileged-pending", Severity: alert.Critical, ChainTime: now,
		Summary: fmt.Sprintf("%stimelock call %s on %s executable %s (in %s)", prefix, op.Fn, e.cfg.NameOf(op.Target),
			op.ETA.Format(time.RFC3339), op.ETA.Sub(now).Round(time.Minute)), Fields: f})
}

// timelockETAs pages again as a privileged call nears its ETA: once the
// delay has passed, anyone can execute it.
func (e *Engine) timelockETAs(now time.Time) {
	for _, op := range e.sortedPending() {
		if op.Priv && !op.warned && op.ETA.Sub(now) <= e.cfg.TimelockWarn {
			op.warned = true
			e.emitPending(op, now, "near ETA: ")
		}
	}
}

func (e *Engine) matchOrder(truth offchain.Truth, token, rcpt common.Address, amt *big.Int) (string, bool) {
	for _, o := range truth.SettledOrders() {
		if !e.matched[o.Ref] && o.Token == token && o.Recipient == rcpt && o.Amount != nil && o.Amount.Cmp(amt) == 0 {
			return o.Ref, true
		}
	}
	return "", false
}

func (e *Engine) roleSet(contract common.Address, role [32]byte) map[common.Address]bool {
	m, ok := e.holders[contract]
	if !ok {
		m = map[[32]byte]map[common.Address]bool{}
		e.holders[contract] = m
	}
	s, ok := m[role]
	if !ok {
		s = map[common.Address]bool{}
		m[role] = s
	}
	return s
}

// allowed returns the matrix holders for a role on a contract kind, and
// whether the role appears in the matrix at all.
func (e *Engine) allowed(kind, role string) (map[common.Address]bool, bool) {
	holders, ok := e.cfg.Roles[kind][role]
	out := map[common.Address]bool{}
	for _, h := range holders {
		a, _ := e.cfg.Resolve(h)
		out[a] = true
	}
	return out, ok
}

// diffHolders compares replayed role holders with the matrix. AccessControl
// cannot be enumerated on-chain, so the replayed event history is the only
// complete list of holders; anyone on it whom the matrix does not allow pages.
func (e *Engine) diffHolders(now time.Time) { e.diffHoldersOf(nil, now) }

// diffHoldersOf checks only the given contracts (all when only is nil).
func (e *Engine) diffHoldersOf(only map[common.Address]bool, now time.Time) {
	for contract, roles := range e.holders {
		if only != nil && !only[contract] {
			continue
		}
		kind := e.cfg.Kind(contract)
		for role, set := range roles {
			rn := chain.RoleName(role)
			allowed, _ := e.allowed(kind, rn)
			for acct := range set {
				if !allowed[acct] {
					e.emit(alert.Alert{Rule: "role-drift", Severity: alert.Critical, ChainTime: now,
						Summary: fmt.Sprintf("%s holds %s on %s, which the role matrix does not allow", e.cfg.NameOf(acct), rn, e.cfg.NameOf(contract)),
						Fields:  map[string]string{"contract": e.cfg.NameOf(contract), "role": rn, "account": e.cfg.NameOf(acct), "subject": e.cfg.NameOf(contract) + "/" + rn + "/" + acct.Hex()}})
				}
			}
		}
	}
}

func (e *Engine) contractsOf(kind string) []common.Address {
	switch kind {
	case "issuance_manager":
		return []common.Address{e.cfg.IssuanceManager}
	case "timelock":
		return []common.Address{e.cfg.Timelock}
	case "sanctions_mirror":
		return []common.Address{e.cfg.SanctionsMirror}
	case "factory":
		return []common.Address{e.cfg.Factory}
	}
	var out []common.Address
	for _, t := range e.cfg.Tokens {
		switch kind {
		case "token":
			out = append(out, t.Token)
		case "nav":
			out = append(out, t.NAV)
		case "forwarder":
			if t.Forwarder != (common.Address{}) {
				out = append(out, t.Forwarder)
			}
		}
	}
	return out
}

// Audit reads state directly, independent of the event scan: the matrix's
// listed holders still hold their roles, the deployer holds none, owners and
// deploy-time values are unchanged, the timelock delay is intact, and every
// token's sanctions oracle still flags a known-listed probe address.
func (e *Engine) Audit(ctx context.Context) error {
	_, now, err := e.c.Head(ctx)
	if err != nil {
		return err
	}
	fail := func(rule, summary, subject string) {
		e.emit(alert.Alert{Rule: rule, Severity: alert.Critical, Summary: summary, ChainTime: now,
			Fields: map[string]string{"subject": subject}})
	}
	var errs []error
	for kind, roles := range e.cfg.Roles {
		for _, addr := range e.contractsOf(kind) {
			for role, holders := range roles {
				for _, h := range holders {
					a, _ := e.cfg.Resolve(h)
					ok, err := e.c.HasRole(ctx, addr, role, a)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					if !ok {
						fail("role-missing", fmt.Sprintf("%s does not hold %s on %s", h, role, e.cfg.NameOf(addr)), e.cfg.NameOf(addr)+role+h)
					}
				}
				for _, p := range e.cfg.MustHoldNothing {
					a, _ := e.cfg.Resolve(p)
					ok, err := e.c.HasRole(ctx, addr, role, a)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					if ok {
						fail("role-drift", fmt.Sprintf("%s still holds %s on %s", p, role, e.cfg.NameOf(addr)), e.cfg.NameOf(addr)+"/"+role+"/"+a.Hex())
					}
				}
			}
		}
	}
	for kind, want := range e.cfg.Owners {
		wa, _ := e.cfg.Resolve(want)
		for _, addr := range e.contractsOf(kind) {
			got, err := e.c.Owner(ctx, addr)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if got != wa {
				fail("owner-drift", fmt.Sprintf("%s is owned by %s, expected %s", e.cfg.NameOf(addr), e.cfg.NameOf(got), want), e.cfg.NameOf(addr))
			}
		}
	}
	for kind, views := range e.cfg.Fixed {
		for view, want := range views {
			wa, _ := e.cfg.Resolve(want)
			for _, addr := range e.contractsOf(kind) {
				got, err := e.c.Addr(ctx, addr, view)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				if got != wa {
					fail("fixed-value-changed", fmt.Sprintf("%s.%s is %s, expected %s", e.cfg.NameOf(addr), view, e.cfg.NameOf(got), want), e.cfg.NameOf(addr)+view)
				}
			}
		}
	}
	for _, t := range e.cfg.Tokens {
		if t.Forwarder == (common.Address{}) {
			continue
		}
		got, err := e.c.Addr(ctx, t.Forwarder, "upstreamOracle")
		if err != nil {
			errs = append(errs, err)
		} else if got != t.NAV {
			fail("fixed-value-changed", fmt.Sprintf("forwarder of %s reads %s, not its NAV feed", t.Symbol, e.cfg.NameOf(got)), t.Symbol+"upstream")
		}
	}
	if e.cfg.SanctionsProbe != (common.Address{}) {
		for _, t := range e.cfg.Tokens {
			oracle, err := e.c.Addr(ctx, t.Token, "sanctionsList")
			if err != nil {
				errs = append(errs, err)
				continue
			}
			out, err := e.c.View(ctx, oracle, "isSanctioned", e.cfg.SanctionsProbe)
			if err != nil {
				errs = append(errs, err) // a read failure is not a finding
				continue
			}
			if !out[0].(bool) {
				fail("sanctions-not-screening", fmt.Sprintf("%s's sanctions oracle no longer flags the probe address %s", t.Symbol, e.cfg.SanctionsProbe.Hex()), t.Symbol+"probe")
			}
		}
	}
	d, err := e.c.Uint(ctx, e.cfg.Timelock, "getMinDelay")
	if err != nil {
		errs = append(errs, err)
	} else if secs(d) < e.cfg.MinTimelockDelay {
		fail("timelock-short-delay", fmt.Sprintf("timelock delay is %s, below the production minimum", secs(d)), "min-delay")
	}
	return errors.Join(errs...)
}

// periodic runs the state checks that no event announces: supply against
// custody, and NAV pushes that did not happen. One failing series does not
// stop the checks on the others.
func (e *Engine) periodic(ctx context.Context, now time.Time) error {
	e.cur, e.truthErr = nil, nil
	var errs []error
	for _, t := range e.cfg.Tokens {
		if err := e.checkSeries(ctx, t, now); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.Symbol, err))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) checkSeries(ctx context.Context, t Token, now time.Time) error {
	supply, err := e.c.Uint(ctx, t.Token, "totalSupply")
	if err != nil {
		return err
	}
	if truth, ok := e.getTruth(); ok {
		cu, known := truth.CustodyUnits(t.Token)
		switch {
		case !known && supply.Sign() > 0:
			e.emit(alert.Alert{Rule: "custody-unknown", Severity: alert.High, ChainTime: now,
				Summary: fmt.Sprintf("%s has %s on-chain and no custodied position on record", t.Symbol, fmtUnits(supply)),
				Fields:  map[string]string{"series": t.Symbol, "subject": t.Symbol}})
		case known && supply.Cmp(cu) > 0:
			e.emit(alert.Alert{Rule: "supply-exceeds-custody", Severity: alert.Critical, ChainTime: now,
				Summary: fmt.Sprintf("%s on-chain supply %s exceeds the custodied position %s", t.Symbol, fmtUnits(supply), fmtUnits(cu)),
				Fields:  map[string]string{"series": t.Symbol, "supply": supply.String(), "custody": cu.String(), "subject": t.Symbol + "/" + supply.String()}})
		}
	}
	if e.cal == nil {
		return nil
	}
	_, updated, err := e.c.LatestNAV(ctx, t.NAV)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if supply.Sign() == 0 {
			return nil // a new series before its first push and first mint
		}
		e.emit(alert.Alert{Rule: "nav-unreadable", Severity: alert.High, ChainTime: now,
			Summary: fmt.Sprintf("%s has %s outstanding and its NAV feed cannot be read: %v", t.Symbol, fmtUnits(supply), err),
			Fields:  map[string]string{"series": t.Symbol, "subject": t.Symbol}})
		return nil
	}
	due, err := e.cal.LastDueClose(now, e.cfg.NAVGrace)
	var nc calendar.ErrNotCovered
	if errors.As(err, &nc) {
		// Keep checking on weekdays only instead of switching off: that may
		// page on an unlisted holiday, which is the right way to fail.
		e.emit(alert.Alert{Rule: "calendar-not-covered", Severity: alert.High, ChainTime: now,
			Summary: err.Error() + "; checking weekdays only until it is updated", Fields: map[string]string{"subject": nc.Date[:7]}})
		due, err = e.cal.LastDueCloseWeekdays(now, e.cfg.NAVGrace)
	}
	if err != nil {
		return err
	}
	if updated.Before(due) {
		e.emit(alert.Alert{Rule: "nav-push-missed", Severity: alert.High, ChainTime: now,
			Summary: fmt.Sprintf("%s NAV not pushed for the %s cut-off; last push %s", t.Symbol, due.Format("2006-01-02 15:04 MST"), updated.Format(time.RFC3339)),
			Fields:  map[string]string{"series": t.Symbol, "due": due.Format(time.RFC3339), "last_push": updated.Format(time.RFC3339), "subject": t.Symbol + due.Format("2006-01-02")}})
	}
	return nil
}

func divergenceBps(a, ref *big.Int) int64 {
	if ref.Sign() == 0 {
		return 1 << 30
	}
	d := new(big.Int).Sub(a, ref)
	d.Abs(d)
	d.Mul(d, big.NewInt(10000))
	d.Quo(d, ref)
	if !d.IsInt64() {
		return 1 << 30
	}
	return d.Int64()
}

var e18 = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)

func fmtUnits(v *big.Int) string {
	return new(big.Int).Quo(v, e18).String() + " tokens"
}

func fmtPrice(v *big.Int) string {
	f, _ := new(big.Float).Quo(new(big.Float).SetInt(v), big.NewFloat(1e8)).Float64()
	return fmt.Sprintf("$%.4f", f)
}

// describeCall decodes the arguments of the calls a reviewer most needs to
// read before the delay runs out.
func describeCall(cfg *Config, fn string, data []byte) string {
	if len(data) < 4 {
		return ""
	}
	args := data[4:]
	word := func(i int) []byte {
		if len(args) < (i+1)*32 {
			return nil
		}
		return args[i*32 : (i+1)*32]
	}
	switch fn {
	case "grantRole", "revokeRole":
		r, a := word(0), word(1)
		if r == nil || a == nil {
			return ""
		}
		return chain.RoleName([32]byte(r)) + " -> " + cfg.NameOf(common.BytesToAddress(a))
	case "upgradeToAndCall", "setWithdrawalWallet", "setUpstreamOracle", "setSanctionsList", "transferOwnership", "setForwardingOracle":
		if w := word(0); w != nil {
			return cfg.NameOf(common.BytesToAddress(w))
		}
	case "updateDelay":
		if w := word(0); w != nil {
			return new(big.Int).SetBytes(w).String() + "s"
		}
	}
	return ""
}
