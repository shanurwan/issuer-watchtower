// Package keeper syncs OFAC-listed EVM addresses into an on-chain sanctions
// mirror.
//
// The mirror screens every transfer, so the keeper is a privileged writer in
// both directions: an add it should not make freezes an innocent holder, and
// a removal it should not make lets a designated address move tokens again.
// The two directions are treated differently on purpose:
//
//   - adds are applied in the same run: a new designation is a legal
//     obligation from the moment it is published;
//   - removals wait until the address has been absent from two publications
//     AND for MinAbsentAge of wall-clock time, and at most MaxRemovals go out
//     per run. A truncated download, a format change or a couple of forged
//     feeds served back to back cannot unlist anyone.
//
// Any doubt about the feed itself (an older or future-dated publication, a
// sharp drop in entries) refuses the whole run and writes nothing. A refused
// run is a page, not a silent skip.
//
// The keeper writes; it does not watch itself. The watchtower checks every
// removal against its own copy of the OFAC list, fetched independently.
package keeper

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shanurwan/issuer-watchtower/internal/ofac"
)

type Options struct {
	MaxDropPct    int           // refuse if the EVM address count falls by more than this
	Confirmations int           // publications an address must be absent from before removal
	MinAbsentAge  time.Duration // and for at least this long
	MaxFuture     time.Duration // refuse publications dated later than now + this (OFAC dates are US days, never ahead of UTC)
	MaxAdds       int           // refuse a publication that adds more addresses than this (after the first run)
	MaxRemovals   int           // removals per run
	Batch         int           // addresses per transaction
	DryRun        bool
}

func DefaultOptions() Options {
	return Options{MaxDropPct: 10, Confirmations: 2, MinAbsentAge: 72 * time.Hour, MaxAdds: 25,
		MaxRemovals: 10, Batch: 100}
}

// State is what the keeper remembers between runs.
type State struct {
	LastPublished   time.Time                    `json:"last_published"`
	LastEVMCount    int                          `json:"last_evm_count"`
	LastRecordCount int                          `json:"last_record_count"`
	Managed         map[common.Address]bool      `json:"managed"`      // addresses this keeper wrote to the mirror
	Absent          map[common.Address]int       `json:"absent"`       // publications missing from
	AbsentSince     map[common.Address]time.Time `json:"absent_since"` // first run that saw it missing
	LastSuccess     time.Time                    `json:"last_success"`
}

func NewState() *State {
	return &State{Managed: map[common.Address]bool{}, Absent: map[common.Address]int{}, AbsentSince: map[common.Address]time.Time{}}
}

func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return NewState(), nil
	}
	if err != nil {
		return nil, err
	}
	s := NewState()
	return s, json.Unmarshal(b, s)
}

func (s *State) Save(path string) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *State) Clone() *State {
	c := *s
	c.Managed, c.Absent, c.AbsentSince = map[common.Address]bool{}, map[common.Address]int{}, map[common.Address]time.Time{}
	for k, v := range s.AbsentSince {
		c.AbsentSince[k] = v
	}
	for k, v := range s.Managed {
		c.Managed[k] = v
	}
	for k, v := range s.Absent {
		c.Absent[k] = v
	}
	return &c
}

// Mirror is the on-chain side.
type Mirror interface {
	IsSanctioned(common.Address) (bool, error)
	// Forwarding reports whether the mirror also asks a vendor oracle, whose
	// flag a local removal does not override (upstream §5.6).
	Forwarding() (bool, error)
	Add([]common.Address) error
	Remove([]common.Address) error
}

type Report struct {
	Published time.Time        `json:"published"`
	EVMCount  int              `json:"evm_count"`
	Added     []common.Address `json:"added,omitempty"`
	Removed   []common.Address `json:"removed,omitempty"`
	Held      []common.Address `json:"held_removals,omitempty"`
	// StillFlagged: removed locally but still flagged by the vendor oracle.
	StillFlagged []common.Address `json:"still_flagged_by_vendor,omitempty"`
	Refused      string           `json:"refused,omitempty"`
}

// Refusal is returned when the feed fails a sanity check. Nothing was written.
type Refusal struct{ Reason string }

func (r Refusal) Error() string { return "keeper refused the feed: " + r.Reason }

func Sync(l *ofac.List, st *State, m Mirror, o Options, now time.Time) (Report, error) {
	rep := Report{Published: l.Published, EVMCount: len(l.Addrs)}
	refuse := func(format string, a ...any) (Report, error) {
		rep.Refused = fmt.Sprintf(format, a...)
		return rep, Refusal{rep.Refused}
	}
	if l.Published.After(now.Add(o.MaxFuture)) {
		return refuse("publication dated %s is in the future", l.Published.Format("2006-01-02"))
	}
	if l.Published.Before(st.LastPublished) {
		return refuse("publication %s is older than the last one applied (%s)",
			l.Published.Format("2006-01-02"), st.LastPublished.Format("2006-01-02"))
	}
	if st.LastEVMCount > 0 && len(l.Addrs)*100 < st.LastEVMCount*(100-o.MaxDropPct) {
		return refuse("EVM address count fell from %d to %d (more than %d%%)", st.LastEVMCount, len(l.Addrs), o.MaxDropPct)
	}
	if st.LastRecordCount > 0 && l.RecordCount*100 < st.LastRecordCount*95 {
		return refuse("SDN record count fell from %d to %d", st.LastRecordCount, l.RecordCount)
	}
	if len(l.Addrs) == 0 {
		return refuse("no EVM addresses in the list")
	}

	// Add every listed address the keeper has not written itself, even if
	// the mirror already reads it as sanctioned through a vendor oracle: the
	// local entry is what remains if that vendor stops flagging it.
	var add []common.Address
	for _, a := range l.Addrs {
		ok, err := m.IsSanctioned(a)
		if err != nil {
			return rep, err
		}
		if !ok || !st.Managed[a] {
			add = append(add, a)
		}
	}
	// A sudden jump in new entries freezes holders as surely as a drop
	// unlists them; past the first run, a large add needs a human.
	if !st.LastPublished.IsZero() && o.MaxAdds > 0 && len(add) > o.MaxAdds {
		return refuse("%d new addresses in one publication (limit %d); confirm and run with a higher limit", len(add), o.MaxAdds)
	}

	newPub := l.Published.After(st.LastPublished)
	absent, since := map[common.Address]int{}, map[common.Address]time.Time{}
	var remove []common.Address
	for _, a := range sortedKeys(st.Managed) {
		if l.Has(a) {
			continue
		}
		n := st.Absent[a]
		if newPub {
			n++
		}
		first, seen := st.AbsentSince[a]
		if !seen {
			first = now
		}
		absent[a], since[a] = n, first
		if n >= o.Confirmations && now.Sub(first) >= o.MinAbsentAge && len(remove) < o.MaxRemovals {
			remove = append(remove, a)
		} else {
			rep.Held = append(rep.Held, a)
		}
	}

	if !o.DryRun {
		for i := 0; i < len(add); i += o.Batch {
			if err := m.Add(add[i:min(i+o.Batch, len(add))]); err != nil {
				return rep, err
			}
		}
		if len(remove) > 0 {
			if err := m.Remove(remove); err != nil {
				return rep, err
			}
		}
		// Read back: the run only counts if the chain now says what we meant.
		for _, a := range add {
			if ok, err := m.IsSanctioned(a); err != nil || !ok {
				return rep, fmt.Errorf("read-back: %s not sanctioned after add (%v)", a.Hex(), err)
			}
		}
		fwd, err := m.Forwarding()
		if err != nil {
			return rep, err
		}
		for _, a := range remove {
			ok, err := m.IsSanctioned(a)
			if err != nil {
				return rep, err
			}
			if ok && !fwd {
				return rep, fmt.Errorf("read-back: %s still sanctioned after remove", a.Hex())
			}
			if ok {
				rep.StillFlagged = append(rep.StillFlagged, a)
			}
		}
	}
	rep.Added, rep.Removed = add, remove
	if o.DryRun {
		return rep, nil
	}

	for _, a := range add {
		st.Managed[a] = true
	}
	for _, a := range remove {
		delete(st.Managed, a)
		delete(absent, a)
		delete(since, a)
	}
	st.Absent, st.AbsentSince = absent, since
	st.LastPublished = l.Published
	st.LastEVMCount = len(l.Addrs)
	st.LastRecordCount = l.RecordCount
	st.LastSuccess = now
	return rep, nil
}

func sortedKeys(m map[common.Address]bool) []common.Address {
	out := make([]common.Address, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}
