package rules

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"gopkg.in/yaml.v3"
)

type Token struct {
	Symbol    string         `yaml:"symbol"`
	ISIN      string         `yaml:"isin"`
	Token     common.Address `yaml:"token"`
	NAV       common.Address `yaml:"nav"`
	Forwarder common.Address `yaml:"forwarder"`
}

type Config struct {
	RPC        string        `yaml:"rpc"`
	Poll       time.Duration `yaml:"poll"`
	Truth      string        `yaml:"truth"` // URL of the off-chain truth snapshot
	Calendar   string        `yaml:"calendar"`
	StartBlock uint64        `yaml:"start_block"`
	AuditEvery int           `yaml:"audit_every_polls"`
	// Confirmations: only blocks this deep are scanned. eth_getLogs does not
	// report reorged logs, so depth is the reorg defence. 0 = head (dev chains).
	Confirmations uint64 `yaml:"confirmations"`
	// MaxHeadAge pages when the newest block is older than this by wall
	// clock (a stalled node freezes "now"). 0 disables (drills move time).
	MaxHeadAge time.Duration `yaml:"max_head_age"`
	// StatePath keeps the block cursor across restarts, so events that land
	// while the watchtower is down still page when it comes back.
	StatePath string `yaml:"state_path"`
	// Renotify re-pages standing conditions while they hold.
	Renotify time.Duration `yaml:"renotify"`
	// RefMaxAge: a reference price older than this cannot vouch for a push.
	RefMaxAge time.Duration `yaml:"reference_max_age"`
	// SanctionsProbe is an address that must always read as sanctioned
	// through every token's oracle; if it stops, screening is off (§18 #8).
	SanctionsProbe common.Address `yaml:"sanctions_probe"`
	// OFACSource is the watchtower's own SDN.XML source (URL or path),
	// fetched independently of the keeper. Empty: use the truth endpoint.
	OFACSource string `yaml:"ofac_source"`
	// OFACRefresh: how often to re-fetch it.
	OFACRefresh time.Duration `yaml:"ofac_refresh"`
	// TimelockWarn pages again when a scheduled privileged call is this
	// close to its ETA (execution is open to anyone).
	TimelockWarn time.Duration `yaml:"timelock_warn"`

	// NAV pages
	NAVGrace         time.Duration `yaml:"nav_grace"`              // after cut-off, before a missing push pages
	NAVMaxDivergence int64         `yaml:"nav_max_divergence_bps"` // vs the reference price

	MinTimelockDelay time.Duration `yaml:"min_timelock_delay"`

	IssuanceManager common.Address `yaml:"issuance_manager"`
	Timelock        common.Address `yaml:"timelock"`
	Factory         common.Address `yaml:"factory"`
	SanctionsMirror common.Address `yaml:"sanctions_mirror"`
	Tokens          []Token        `yaml:"tokens"`

	// Parties names the keys of the role matrix, e.g. subscriber: 0x...
	Parties map[string]common.Address `yaml:"parties"`
	// Roles is the role matrix: contract kind -> role -> holder names.
	// Kinds: issuance_manager, token (every series), sanctions_mirror, timelock.
	Roles map[string]map[string][]string `yaml:"roles"`
	// Owners: kind -> holder name, for Ownable contracts (factory, nav, forwarder).
	Owners map[string]string `yaml:"owners"`
	// Fixed: kind -> view -> holder name, for values set at deployment that
	// must never change (feed emergencyUpdater, rangeGovernor, a token's
	// sanctionsList, the mirror's forwardingOracle).
	Fixed map[string]map[string]string `yaml:"fixed"`
	// MustHoldNothing lists parties that may hold no role anywhere (the deployer).
	MustHoldNothing []string `yaml:"must_hold_nothing"`
	// PrivilegedSelectors are timelock payloads that page when scheduled.
	PrivilegedSelectors map[string]string `yaml:"privileged_selectors"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Poll == 0 {
		c.Poll = 2 * time.Second
	}
	if c.AuditEvery == 0 {
		c.AuditEvery = 30
	}
	if c.NAVGrace == 0 {
		c.NAVGrace = 3 * time.Hour
	}
	if c.NAVMaxDivergence == 0 {
		c.NAVMaxDivergence = 100
	}
	if c.RefMaxAge == 0 {
		c.RefMaxAge = 26 * time.Hour
	}
	if c.TimelockWarn == 0 {
		c.TimelockWarn = 6 * time.Hour
	}
	if c.MinTimelockDelay == 0 {
		c.MinTimelockDelay = 48 * time.Hour
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	for kind, roles := range c.Roles {
		for role, holders := range roles {
			for _, h := range holders {
				if _, err := c.Resolve(h); err != nil {
					return fmt.Errorf("roles.%s.%s: %w", kind, role, err)
				}
			}
		}
	}
	for kind, views := range c.Fixed {
		for view, h := range views {
			if _, err := c.Resolve(h); err != nil {
				return fmt.Errorf("fixed.%s.%s: %w", kind, view, err)
			}
		}
	}
	for kind, h := range c.Owners {
		if _, err := c.Resolve(h); err != nil {
			return fmt.Errorf("owners.%s: %w", kind, err)
		}
	}
	return nil
}

// Resolve turns a holder name into an address. Contract names resolve to the
// configured contracts; "zero" is address(0) (the timelock's open executor).
func (c *Config) Resolve(name string) (common.Address, error) {
	switch name {
	case "timelock":
		return c.Timelock, nil
	case "issuance_manager":
		return c.IssuanceManager, nil
	case "factory":
		return c.Factory, nil
	case "sanctions_mirror":
		return c.SanctionsMirror, nil
	case "zero":
		return common.Address{}, nil
	}
	if a, ok := c.Parties[name]; ok {
		return a, nil
	}
	return common.Address{}, fmt.Errorf("unknown holder %q", name)
}

// NameOf turns an address back into its party or contract name.
func (c *Config) NameOf(a common.Address) string {
	switch a {
	case c.Timelock:
		return "timelock"
	case c.IssuanceManager:
		return "issuance_manager"
	case c.Factory:
		return "factory"
	case c.SanctionsMirror:
		return "sanctions_mirror"
	case common.Address{}:
		return "zero"
	}
	for n, p := range c.Parties {
		if p == a {
			return n
		}
	}
	for _, t := range c.Tokens {
		switch a {
		case t.Token:
			return "token:" + t.Symbol
		case t.NAV:
			return "nav:" + t.Symbol
		case t.Forwarder:
			return "forwarder:" + t.Symbol
		}
	}
	return strings.ToLower(a.Hex())
}

// Kind classifies a watched contract for the role matrix.
func (c *Config) Kind(a common.Address) string {
	switch a {
	case c.IssuanceManager:
		return "issuance_manager"
	case c.Timelock:
		return "timelock"
	case c.Factory:
		return "factory"
	case c.SanctionsMirror:
		return "sanctions_mirror"
	}
	for _, t := range c.Tokens {
		switch a {
		case t.Token:
			return "token"
		case t.NAV:
			return "nav"
		case t.Forwarder:
			return "forwarder"
		}
	}
	return ""
}

func (c *Config) Watched() []common.Address {
	out := []common.Address{c.IssuanceManager, c.Timelock, c.Factory, c.SanctionsMirror}
	for _, t := range c.Tokens {
		out = append(out, t.Token, t.NAV)
		if t.Forwarder != (common.Address{}) {
			out = append(out, t.Forwarder)
		}
	}
	return out
}

func (c *Config) TokenByAddr(a common.Address) (Token, bool) {
	for _, t := range c.Tokens {
		if t.Token == a {
			return t, true
		}
	}
	return Token{}, false
}

func (c *Config) TokenByNAV(a common.Address) (Token, bool) {
	for _, t := range c.Tokens {
		if t.NAV == a {
			return t, true
		}
	}
	return Token{}, false
}
