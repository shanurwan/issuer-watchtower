// Package offchain is the watchtower's view of the off-chain truth the
// contracts cannot see: what the broker settled, what the custodian holds,
// who passed KYC, what the bond is worth from a second source, and what the
// sanctions list says today.
//
// In production these come from the issuer backend, the custodian statement
// and a pricing vendor. The contract is the Truth interface; Book is an
// in-memory implementation; it is used directly by the drills and can be
// served over HTTP (Book.ServeHTTP) to a watchtower in another process.
package offchain

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

type Order struct {
	Ref       string         `json:"ref"`
	Token     common.Address `json:"token"`
	Recipient common.Address `json:"recipient"`
	Amount    *big.Int       `json:"amount"` // token units (18 dp)
}

type Truth interface {
	// SettledOrders lists broker-settled subscriptions. Each one licenses
	// exactly one mint; the watchtower remembers which refs it has matched.
	SettledOrders() []Order
	// CustodyUnits is the custodied position of the token's bond, in token units.
	CustodyUnits(token common.Address) (*big.Int, bool)
	KYCApproved(addr common.Address) bool
	// ReferenceNAV is the second-source price in feed units (8 dp).
	ReferenceNAV(token common.Address) (*big.Int, time.Time, bool)
	OFACListed(addr common.Address) bool
}

// Book is an in-memory Truth.
type Book struct {
	mu      sync.Mutex
	orders  []Order
	custody map[common.Address]*big.Int
	kyc     map[common.Address]bool
	ref     map[common.Address]refPrice
	ofac    map[common.Address]bool
}

type refPrice struct {
	P  *big.Int
	At time.Time
}

func NewBook() *Book {
	return &Book{
		custody: map[common.Address]*big.Int{},
		kyc:     map[common.Address]bool{},
		ref:     map[common.Address]refPrice{},
		ofac:    map[common.Address]bool{},
	}
}

func (b *Book) AddSettledOrder(o Order) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.orders = append(b.orders, o)
}

func (b *Book) SettledOrders() []Order {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Order(nil), b.orders...)
}

func (b *Book) AddCustody(token common.Address, delta *big.Int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.custody[token]
	if !ok {
		cur = new(big.Int)
	}
	b.custody[token] = new(big.Int).Add(cur, delta)
}

func (b *Book) CustodyUnits(token common.Address) (*big.Int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.custody[token]
	if !ok {
		return nil, false
	}
	return new(big.Int).Set(v), true
}

func (b *Book) ApproveKYC(a common.Address) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.kyc[a] = true
}

func (b *Book) KYCApproved(a common.Address) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.kyc[a]
}

func (b *Book) SetReferenceNAV(token common.Address, p *big.Int, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ref[token] = refPrice{new(big.Int).Set(p), at}
}

func (b *Book) ReferenceNAV(token common.Address) (*big.Int, time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.ref[token]
	if !ok {
		return nil, time.Time{}, false
	}
	return new(big.Int).Set(r.P), r.At, true
}

func (b *Book) SetOFAC(addrs []common.Address) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ofac = map[common.Address]bool{}
	for _, a := range addrs {
		b.ofac[a] = true
	}
}

func (b *Book) OFACListed(a common.Address) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ofac[a]
}

// ServeHTTP exposes the book read-only as JSON, for a watchtower running in
// another process: GET /truth.
func (b *Book) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	snap := Snapshot{Orders: b.orders, Custody: map[string]string{}, KYC: nil, Ref: map[string]RefJSON{}}
	for k, v := range b.custody {
		snap.Custody[k.Hex()] = v.String()
	}
	for k := range b.kyc {
		snap.KYC = append(snap.KYC, k)
	}
	for k, v := range b.ref {
		snap.Ref[k.Hex()] = RefJSON{v.P.String(), v.At}
	}
	for k := range b.ofac {
		snap.OFAC = append(snap.OFAC, k)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snap)
}

type Snapshot struct {
	Orders  []Order            `json:"settled_orders"`
	Custody map[string]string  `json:"custody_units"`
	KYC     []common.Address   `json:"kyc_approved"`
	Ref     map[string]RefJSON `json:"reference_nav"`
	OFAC    []common.Address   `json:"ofac_listed"`
}

type RefJSON struct {
	Price string    `json:"price"`
	At    time.Time `json:"at"`
}

var httpClient = &http.Client{Timeout: 10 * time.Second}

func num(field, v string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(v, 10)
	if !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("truth endpoint: %s: %q is not a non-negative integer", field, v)
	}
	return n, nil
}

// FetchBook loads a Snapshot from url into a fresh Book. A malformed number
// is an error, never a silent zero.
func FetchBook(url string) (*Book, error) {
	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("truth endpoint: %s", resp.Status)
	}
	var s Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return nil, err
	}
	b := NewBook()
	for _, o := range s.Orders {
		if o.Amount == nil || o.Ref == "" {
			return nil, fmt.Errorf("truth endpoint: settled order without ref or amount")
		}
	}
	b.orders = s.Orders
	for k, v := range s.Custody {
		n, err := num("custody "+k, v)
		if err != nil {
			return nil, err
		}
		b.custody[common.HexToAddress(k)] = n
	}
	for _, a := range s.KYC {
		b.kyc[a] = true
	}
	for k, v := range s.Ref {
		n, err := num("reference "+k, v.Price)
		if err != nil {
			return nil, err
		}
		b.ref[common.HexToAddress(strings.TrimSpace(k))] = refPrice{n, v.At}
	}
	for _, a := range s.OFAC {
		b.ofac[a] = true
	}
	return b, nil
}

// Clone copies the book, so a drill can restore it alongside a chain snapshot.
func (b *Book) Clone() *Book {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := NewBook()
	c.orders = append([]Order(nil), b.orders...)
	for k, v := range b.custody {
		c.custody[k] = new(big.Int).Set(v)
	}
	for k, v := range b.kyc {
		c.kyc[k] = v
	}
	for k, v := range b.ref {
		c.ref[k] = v
	}
	for k, v := range b.ofac {
		c.ofac[k] = v
	}
	return c
}
