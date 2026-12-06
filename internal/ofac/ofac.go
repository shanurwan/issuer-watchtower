// Package ofac reads EVM addresses out of the OFAC SDN list (SDN.XML).
package ofac

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// Source is the public SDN export.
const Source = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"

type List struct {
	Published   time.Time
	RecordCount int // entries in the whole SDN list, not only crypto
	Addrs       []common.Address
	// Types counts EVM addresses per OFAC id type ("Digital Currency Address - ETH", ...).
	Types map[string]int
}

var evmAddr = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)

// Parse reads SDN.XML. Any "Digital Currency Address - *" entry whose value
// is a 20-byte hex address counts, whatever the ticker (ETH, USDT, USDC,
// ARB, BSC...). For an externally owned address the same key exists on every
// EVM chain, so listing it on each chain's mirror is the cautious reading;
// a contract address listed for one chain may mean nothing on another.
func Parse(r io.Reader) (*List, error) {
	dec := xml.NewDecoder(r)
	l := &List{Types: map[string]int{}}
	seen := map[common.Address]bool{}
	var path []string
	var idType, idNumber, text strings.Builder
	inID := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("SDN.XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			text.Reset()
			if t.Name.Local == "id" {
				inID = true
				idType.Reset()
				idNumber.Reset()
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			v := strings.TrimSpace(text.String())
			switch t.Name.Local {
			case "Publish_Date":
				p, err := time.Parse("01/02/2006", v)
				if err != nil {
					return nil, fmt.Errorf("Publish_Date %q: %w", v, err)
				}
				l.Published = p
			case "Record_Count":
				fmt.Sscan(v, &l.RecordCount)
			case "idType":
				if inID {
					idType.WriteString(v)
				}
			case "idNumber":
				if inID {
					idNumber.WriteString(v)
				}
			case "id":
				inID = false
				ty, num := idType.String(), idNumber.String()
				if strings.HasPrefix(ty, "Digital Currency Address - ") && evmAddr.MatchString(num) {
					a := common.HexToAddress(num)
					if !seen[a] {
						seen[a] = true
						l.Addrs = append(l.Addrs, a)
					}
					l.Types[ty]++
				}
			}
			text.Reset()
			path = path[:len(path)-1]
		}
	}
	if l.Published.IsZero() {
		return nil, fmt.Errorf("SDN.XML: no Publish_Date; not an SDN export")
	}
	sort.Slice(l.Addrs, func(i, j int) bool { return bytes.Compare(l.Addrs[i][:], l.Addrs[j][:]) < 0 })
	return l, nil
}

func (l *List) Has(a common.Address) bool {
	i := sort.Search(len(l.Addrs), func(i int) bool { return bytes.Compare(l.Addrs[i][:], a[:]) >= 0 })
	return i < len(l.Addrs) && l.Addrs[i] == a
}

// FromAddrs builds a list from addresses, sorted for Has.
func FromAddrs(published time.Time, addrs []common.Address) *List {
	l := &List{Published: published, Addrs: append([]common.Address(nil), addrs...)}
	sort.Slice(l.Addrs, func(i, j int) bool { return bytes.Compare(l.Addrs[i][:], l.Addrs[j][:]) < 0 })
	return l
}

// Fetch reads SDN.XML from a local path or an http(s) URL.
func Fetch(src string) (*List, error) {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		f, err := os.Open(src)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return Parse(f)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", src, resp.Status)
	}
	return Parse(resp.Body)
}

// Cached fetches the SDN list itself, independent of the keeper and the
// issuer backend. A failed refresh keeps the last good list for up to three
// days, then reports the list unavailable (which pages).
func Cached(src string, every time.Duration) func() (*List, error) {
	if every == 0 {
		every = 6 * time.Hour
	}
	var mu sync.Mutex
	var last *List
	var fetched, tried time.Time
	return func() (*List, error) {
		mu.Lock()
		defer mu.Unlock()
		if last != nil && time.Since(tried) < every {
			return last, nil
		}
		tried = time.Now()
		l, err := Fetch(src)
		if err == nil && len(l.Addrs) > 0 {
			last, fetched = l, time.Now()
			return last, nil
		}
		if last != nil && time.Since(fetched) < 72*time.Hour {
			return last, nil
		}
		if err == nil {
			err = fmt.Errorf("%s lists no EVM addresses", src)
		}
		return nil, err
	}
}
