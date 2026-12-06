package main

import (
	"encoding/json"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/shanurwan/issuer-watchtower/internal/rules"
)

// Anvil's default dev keys (mnemonic "test test ... junk"). Public test keys,
// never used anywhere real.
var devKeys = [12]string{
	"ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
	"59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
	"5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
	"7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
	"47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
	"8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
	"92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
	"4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
	"dbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
	"2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
	"f214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897",
	"701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82",
}

// Key slots, matching stack/Stack.s.sol.
const (
	kDeployer = iota
	kGovernance
	kOps
	kSubscriber
	kRedeemer
	kCompliance
	kNAV
	kKeeper
	kAP1
	kAP2
	kAttacker
	kIssuancePauser
)

var slotName = map[int]string{
	kDeployer: "deployer", kGovernance: "governance", kOps: "ops", kSubscriber: "subscriber",
	kRedeemer: "redeemer", kCompliance: "compliance", kNAV: "nav_signer", kKeeper: "keeper",
	kAP1: "ap1", kAP2: "ap2", kAttacker: "attacker", kIssuancePauser: "issuance_pauser",
}

func devAddr(i int) common.Address {
	k, _ := crypto.HexToECDSA(devKeys[i])
	return crypto.PubkeyToAddress(k.PublicKey)
}

type Stack struct {
	Timelock        common.Address `json:"timelock"`
	IssuanceManager common.Address `json:"issuanceManager"`
	Factory         common.Address `json:"factory"`
	SanctionsMirror common.Address `json:"sanctionsMirror"`
	TokenCAT        common.Address `json:"tokenCAT"`
	NavCAT          common.Address `json:"navCAT"`
	ForwarderCAT    common.Address `json:"forwarderCAT"`
	TokenCITI       common.Address `json:"tokenCITI"`
	NavCITI         common.Address `json:"navCITI"`
	ForwarderCITI   common.Address `json:"forwarderCITI"`
}

func loadStack(path string) (*Stack, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Stack
	return &s, json.Unmarshal(b, &s)
}

func sel(sig string) string {
	return "0x" + common.Bytes2Hex(crypto.Keccak256([]byte(sig))[:4])
}

// watchConfig is the role matrix of the upstream ARCHITECTURE.md §6.1,
// written as data. The watchtower checks the live chain against it.
func watchConfig(s *Stack, rpc string, poll time.Duration) *rules.Config {
	parties := map[string]common.Address{}
	for i, n := range slotName {
		parties[n] = devAddr(i) // APs and the attacker are named only so alerts read well
	}
	return &rules.Config{
		RPC: rpc, Poll: poll, AuditEvery: 30,
		NAVGrace: 3 * time.Hour, NAVMaxDivergence: 100, MinTimelockDelay: 48 * time.Hour,
		RefMaxAge: 26 * time.Hour, TimelockWarn: 6 * time.Hour,
		IssuanceManager: s.IssuanceManager, Timelock: s.Timelock, Factory: s.Factory, SanctionsMirror: s.SanctionsMirror,
		Tokens: []rules.Token{
			{Symbol: "CAT28", ISIN: "US14913UBF66", Token: s.TokenCAT, NAV: s.NavCAT, Forwarder: s.ForwarderCAT},
			{Symbol: "C28", ISIN: "US172967LD18", Token: s.TokenCITI, NAV: s.NavCITI, Forwarder: s.ForwarderCITI},
		},
		Parties: parties,
		Roles: map[string]map[string][]string{
			"issuance_manager": {
				"DEFAULT_ADMIN_ROLE":   {"timelock"},
				"SUBSCRIBER_ROLE":      {"subscriber"},
				"REDEEMER_ROLE":        {"redeemer"},
				"WHITELIST_ADMIN_ROLE": {"compliance"},
				"REGISTRAR_ROLE":       {"factory"},
				"ISSUANCE_PAUSER_ROLE": {"issuance_pauser"},
			},
			"token": {
				"DEFAULT_ADMIN_ROLE": {"timelock"},
				"MINTER_ROLE":        {"issuance_manager"},
				"BURNER_ROLE":        {"issuance_manager"},
				"PAUSER_ROLE":        {"ops"},
				"DOCUMENT_ROLE":      {"ops"},
			},
			"sanctions_mirror": {
				"DEFAULT_ADMIN_ROLE":     {"compliance"},
				"SANCTIONS_UPDATER_ROLE": {"keeper"},
			},
			"timelock": {
				"DEFAULT_ADMIN_ROLE": {"timelock"},
				"PROPOSER_ROLE":      {"governance"},
				"CANCELLER_ROLE":     {"governance"},
				"EXECUTOR_ROLE":      {"zero"},
			},
		},
		Owners: map[string]string{"factory": "timelock", "nav": "nav_signer", "forwarder": "timelock"},
		// Set once by TokenFactory.deployToken and the mirror's constructor:
		// the feed's guardian is the series operator, its range governor the
		// factory owner; every token screens through the mirror, which
		// forwards to no vendor oracle in this stack.
		Fixed: map[string]map[string]string{
			"nav":              {"emergencyUpdater": "ops", "rangeGovernor": "timelock"},
			"token":            {"sanctionsList": "sanctions_mirror"},
			"sanctions_mirror": {"forwardingOracle": "zero"},
		},
		SanctionsProbe:  seedSanctioned,
		MustHoldNothing: []string{"deployer"},
		PrivilegedSelectors: map[string]string{
			sel("grantRole(bytes32,address)"):        "grantRole",
			sel("revokeRole(bytes32,address)"):       "revokeRole",
			sel("upgradeToAndCall(address,bytes)"):   "upgradeToAndCall",
			sel("setWithdrawalWallet(address)"):      "setWithdrawalWallet",
			sel("setUpstreamOracle(address)"):        "setUpstreamOracle",
			sel("setSanctionsList(address,address)"): "setSanctionsList",
			sel("setStalenessThreshold(uint256)"):    "setStalenessThreshold",
			sel("setAnswerRange(uint256,uint256)"):   "setAnswerRange",
			sel("updateDelay(uint256)"):              "updateDelay",
			sel("setDailyCap(address,uint256)"):      "setDailyCap",
			sel("transferOwnership(address)"):        "transferOwnership",
			sel("setForwardingOracle(address)"):      "setForwardingOracle",
		},
	}
}
