package keeper

import (
	"errors"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shanurwan/issuer-watchtower/internal/ofac"
)

type fakeMirror struct {
	set    map[common.Address]bool
	writes int
}

func (f *fakeMirror) Forwarding() (bool, error)                   { return false, nil }
func (f *fakeMirror) IsSanctioned(a common.Address) (bool, error) { return f.set[a], nil }
func (f *fakeMirror) Add(as []common.Address) error {
	for _, a := range as {
		f.set[a] = true
	}
	f.writes += len(as)
	return nil
}
func (f *fakeMirror) Remove(as []common.Address) error {
	for _, a := range as {
		delete(f.set, a)
	}
	f.writes += len(as)
	return nil
}

func day(s string) time.Time {
	t, _ := time.Parse("2006-01-02", s)
	return t
}

func list(pub string, as []common.Address) *ofac.List {
	l := &ofac.List{Published: day(pub), RecordCount: 1000, Addrs: append([]common.Address(nil), as...)}
	sortAddrs(l.Addrs)
	return l
}

// run syncs a publication as if fetched an hour after it was published.
func run(t *testing.T, pub string, as []common.Address, st *State, m Mirror) (Report, error) {
	t.Helper()
	return Sync(list(pub, as), st, m, DefaultOptions(), day(pub).Add(time.Hour))
}

func TestAddThenDelistNeedsTwoPublications(t *testing.T) {
	m := &fakeMirror{set: map[common.Address]bool{}}
	st := NewState()
	all := addrs(20)
	if _, err := run(t, "2026-12-02", all, st, m); err != nil {
		t.Fatal(err)
	}
	if len(m.set) != 20 {
		t.Fatalf("added %d, want 20", len(m.set))
	}
	gone := all[0]
	rep, err := run(t, "2026-12-09", all[1:], st, m)
	if err != nil || len(rep.Removed) != 0 || len(rep.Held) != 1 || !m.set[gone] {
		t.Fatalf("first absence must hold, got %+v %v", rep, err)
	}
	// The same publication fetched again is not a second absence.
	if rep, _ = run(t, "2026-12-09", all[1:], st, m); len(rep.Removed) != 0 {
		t.Fatal("re-fetch of the same publication removed an address")
	}
	if rep, _ = run(t, "2026-12-16", all[1:], st, m); len(rep.Removed) != 1 || m.set[gone] {
		t.Fatalf("second absence a week later must remove, got %+v", rep)
	}
}

func TestBackToBackForgedFeedsCannotDelist(t *testing.T) {
	m := &fakeMirror{set: map[common.Address]bool{}}
	st := NewState()
	all := addrs(20)
	run(t, "2026-12-02", all, st, m)
	run(t, "2026-12-03", all[1:], st, m)
	rep, err := run(t, "2026-12-04", all[1:], st, m) // two publications, but only 24 h apart
	if err != nil || len(rep.Removed) != 0 || !m.set[all[0]] {
		t.Fatalf("removal inside MinAbsentAge: %+v %v", rep, err)
	}
}

func TestRefusals(t *testing.T) {
	all := addrs(100)
	cases := map[string]struct {
		l   *ofac.List
		now time.Time
	}{
		"rollback":    {list("2026-11-01", all), day("2026-12-09")},
		"sharp drop":  {list("2026-12-09", all[:50]), day("2026-12-09")},
		"future date": {list("2026-12-10", all), day("2026-12-09")},
		"add flood":   {list("2026-12-09", addrs(130)), day("2026-12-09").Add(time.Hour)},
	}
	for name, c := range cases {
		m := &fakeMirror{set: map[common.Address]bool{}}
		st := NewState()
		if _, err := run(t, "2026-12-02", all, st, m); err != nil {
			t.Fatal(err)
		}
		w := m.writes
		_, err := Sync(c.l, st, m, DefaultOptions(), c.now)
		var r Refusal
		if !errors.As(err, &r) || m.writes != w {
			t.Errorf("%s: want refusal with no writes, got %v (writes %d->%d)", name, err, w, m.writes)
		}
	}
}

func TestRemovalCap(t *testing.T) {
	m := &fakeMirror{set: map[common.Address]bool{}}
	st, o := NewState(), DefaultOptions()
	all := addrs(200)
	run(t, "2026-12-02", all, st, m)
	keep := all[15:] // 15 gone: 7.5%, under the refusal threshold
	run(t, "2026-12-09", keep, st, m)
	rep, err := run(t, "2026-12-16", keep, st, m)
	if err != nil || len(rep.Removed) != o.MaxRemovals || len(rep.Held) != 5 {
		t.Fatalf("want %d removed and 5 held, got %d/%d (%v)", o.MaxRemovals, len(rep.Removed), len(rep.Held), err)
	}
}
