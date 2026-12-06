package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/shanurwan/issuer-watchtower/internal/alert"
	"github.com/shanurwan/issuer-watchtower/internal/keeper"
	"github.com/shanurwan/issuer-watchtower/internal/ofac"
)

type KeeperResult struct {
	Name        string          `json:"name"`
	Outcome     string          `json:"outcome"`
	Writes      int             `json:"writes"` // addresses added + removed on chain
	MirrorCheck string          `json:"mirror_check"`
	Reports     []keeper.Report `json:"reports"`
	Watchtower  []alert.Alert   `json:"watchtower_alerts"`
}

// counting wraps the mirror and counts addresses written.
type counting struct {
	keeper.Mirror
	n int
}

func (c *counting) Add(a []common.Address) error    { c.n += len(a); return c.Mirror.Add(a) }
func (c *counting) Remove(a []common.Address) error { c.n += len(a); return c.Mirror.Remove(a) }

// Publication edits on the real SDN.XML bytes.

func withDate(sdn []byte, d time.Time) []byte {
	i := bytes.Index(sdn, []byte("<Publish_Date>"))
	j := bytes.Index(sdn, []byte("</Publish_Date>"))
	out := append([]byte{}, sdn[:i+len("<Publish_Date>")]...)
	out = append(out, d.Format("01/02/2006")...)
	return append(out, sdn[j:]...)
}

// withoutAddr deletes the <id> element that carries addr.
func withoutAddr(sdn []byte, addr string) ([]byte, error) {
	k := bytes.Index(sdn, []byte("<idNumber>"+addr+"</idNumber>"))
	if k < 0 {
		return nil, fmt.Errorf("%s not in SDN.XML", addr)
	}
	i := bytes.LastIndex(sdn[:k], []byte("<id>"))
	j := k + bytes.Index(sdn[k:], []byte("</id>")) + len("</id>")
	return append(append([]byte{}, sdn[:i]...), sdn[j:]...), nil
}

// withNewAddr duplicates the <id> element of an existing ETH entry with a new
// address: a synthetic new designation on a real entity.
func withNewAddr(sdn []byte, existing, added string) ([]byte, error) {
	k := bytes.Index(sdn, []byte("<idNumber>"+existing+"</idNumber>"))
	if k < 0 {
		return nil, fmt.Errorf("%s not in SDN.XML", existing)
	}
	i := bytes.LastIndex(sdn[:k], []byte("<id>"))
	j := k + bytes.Index(sdn[k:], []byte("</id>")) + len("</id>")
	elem := bytes.Replace(sdn[i:j], []byte(existing), []byte(added), 1)
	out := append([]byte{}, sdn[:j]...)
	out = append(out, elem...)
	return append(out, sdn[j:]...), nil
}

func (d *Drill) keeperDrills() ([]KeeperResult, error) {
	var out []KeeperResult
	pub := d.list.Published
	listedETH := ""
	for _, a := range d.list.Addrs {
		if a != seedSanctioned && strings.Contains(string(d.sdn), "<idNumber>"+a.Hex()+"</idNumber>") {
			listedETH = a.Hex()
			break
		}
	}
	if listedETH == "" {
		return nil, errors.New("no checksummed ETH address found to edit")
	}
	newAddr := common.BytesToAddress(crypto.Keccak256([]byte("issuer-watchtower drill: synthetic designation"))[12:]).Hex()

	// The watchtower keeps its own view of what OFAC actually publishes,
	// fetched separately from the keeper's feed. A corrupted feed reaches the
	// keeper only; a real delisting or designation reaches both.
	without := func(x string) []common.Address {
		var out []common.Address
		for _, a := range d.list.Addrs {
			if a.Hex() != x {
				out = append(out, a)
			}
		}
		return out
	}
	type step struct {
		sdn  []byte
		note string
		real []common.Address // what OFAC really lists after this step; nil = unchanged
	}
	broken := keeper.Options{MaxDropPct: 100, Confirmations: 0, MaxRemovals: 1000, Batch: 100}
	cases := []struct {
		name  string
		steps func() ([]step, error)
		check func(m keeper.Mirror) string
		opts  *keeper.Options
	}{
		{"truncated download (40% of the file)", func() ([]step, error) {
			return []step{{d.sdn[:len(d.sdn)*4/10], "", nil}}, nil
		}, d.allStillListed, nil},
		{"format change renames the crypto id type", func() ([]step, error) {
			s := bytes.ReplaceAll(withDate(d.sdn, pub.AddDate(0, 0, 7)), []byte("Digital Currency Address - "), []byte("Digital Currency Addr - "))
			return []step{{s, "", nil}}, nil
		}, d.allStillListed, nil},
		{"older publication served (rollback / stale mirror)", func() ([]step, error) {
			return []step{{withDate(d.sdn, pub.AddDate(0, 0, -14)), "", nil}}, nil
		}, d.allStillListed, nil},
		{"genuine delisting of one address", func() ([]step, error) {
			s1, err := withoutAddr(withDate(d.sdn, pub.AddDate(0, 0, 7)), listedETH)
			if err != nil {
				return nil, err
			}
			s2, _ := withoutAddr(withDate(d.sdn, pub.AddDate(0, 0, 14)), listedETH)
			return []step{{s1, "publication +7d", without(listedETH)}, {s2, "publication +14d", without(listedETH)}}, nil
		}, func(m keeper.Mirror) string {
			ok, _ := m.IsSanctioned(common.HexToAddress(listedETH))
			return fmt.Sprintf("delisted address sanctioned on chain: %v", ok)
		}, nil},
		{"new designation", func() ([]step, error) {
			s, err := withNewAddr(withDate(d.sdn, pub.AddDate(0, 0, 7)), listedETH, newAddr)
			return []step{{s, "", append(append([]common.Address{}, d.list.Addrs...), common.HexToAddress(newAddr))}}, err
		}, func(m keeper.Mirror) string {
			ok, _ := m.IsSanctioned(common.HexToAddress(newAddr))
			return fmt.Sprintf("new address sanctioned on chain: %v", ok)
		}, nil},
		{"glitch drops 8% of addresses (under the refusal threshold)", func() ([]step, error) {
			s := withDate(d.sdn, pub.AddDate(0, 0, 7))
			n := len(d.list.Addrs) * 8 / 100
			dropped := 0
			for _, a := range d.list.Addrs {
				if dropped == n {
					break
				}
				if t, err := withoutAddr(s, a.Hex()); err == nil {
					s = t
					dropped++
				}
			}
			return []step{{s, fmt.Sprintf("%d addresses missing", dropped), nil}}, nil
		}, d.allStillListed, nil},
		{"same glitch, keeper with its safety checks switched off", func() ([]step, error) {
			s := withDate(d.sdn, pub.AddDate(0, 0, 7))
			n := len(d.list.Addrs) * 8 / 100
			dropped := 0
			for _, a := range d.list.Addrs {
				if dropped == n {
					break
				}
				if t, err := withoutAddr(s, a.Hex()); err == nil {
					s = t
					dropped++
				}
			}
			return []step{{s, fmt.Sprintf("%d addresses missing", dropped), nil}}, nil
		}, d.allStillListed, &broken},
	}

	for _, kc := range cases {
		if err := d.reset(); err != nil {
			return nil, err
		}
		mem := alert.NewMemory()
		eng := d.engine(mem)
		if err := eng.Bootstrap(d.ctx); err != nil {
			return nil, err
		}
		steps, err := kc.steps()
		if err != nil {
			return nil, err
		}
		cm := &counting{Mirror: d.mirror()}
		res := KeeperResult{Name: kc.name}
		var outcomes []string
		for _, s := range steps {
			l, perr := ofac.Parse(bytes.NewReader(s.sdn))
			if perr != nil {
				outcomes = append(outcomes, "refused: unparseable feed ("+trim(perr.Error())+")")
				res.Reports = append(res.Reports, keeper.Report{Refused: perr.Error()})
				continue
			}
			opts := keeper.DefaultOptions()
			if kc.opts != nil {
				opts = *kc.opts
			}
			// Each step is fetched a day after its publication date.
			if err := d.mineAt(maxTime(d.now(), l.Published.Add(24*time.Hour))); err != nil {
				return nil, err
			}
			rep, err := keeper.Sync(l, d.kstate, cm, opts, d.now())
			res.Reports = append(res.Reports, rep)
			var ref keeper.Refusal
			switch {
			case errors.As(err, &ref):
				outcomes = append(outcomes, "refused: "+ref.Reason)
			case err != nil:
				return nil, err
			default:
				o := fmt.Sprintf("applied: +%d -%d, %d held", len(rep.Added), len(rep.Removed), len(rep.Held))
				if s.note != "" {
					o = s.note + " -> " + o
				}
				outcomes = append(outcomes, o)
			}
			if s.real != nil {
				d.ofacView = ofac.FromAddrs(l.Published, s.real)
			} else {
				d.ofacView = d.list
			}
			if err := eng.Poll(d.ctx); err != nil {
				return nil, err
			}
		}
		res.Outcome = strings.Join(outcomes, "; ")
		res.Writes = cm.n
		res.MirrorCheck = kc.check(d.mirror())
		// The keeper steps move chain time by days; only the sanctions rules
		// are under test here.
		for _, a := range mem.Snapshot() {
			if strings.HasPrefix(a.Rule, "sanctions") {
				res.Watchtower = append(res.Watchtower, a)
			}
		}
		log.Printf("keeper: %-55s %s (writes=%d, %s, watchtower alerts=%d)", kc.name, res.Outcome, res.Writes, res.MirrorCheck, len(res.Watchtower))
		out = append(out, res)
	}
	return out, nil
}

func (d *Drill) allStillListed(m keeper.Mirror) string {
	n := 0
	for _, a := range d.list.Addrs {
		if ok, _ := m.IsSanctioned(a); ok {
			n++
		}
	}
	return fmt.Sprintf("%d/%d listed addresses still sanctioned", n, len(d.list.Addrs))
}

func trim(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
