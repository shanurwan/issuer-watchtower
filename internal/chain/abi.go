package chain

import (
	"encoding/hex"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/crypto"
)

// One ABI with every event and view the watchtower reads. Kept by hand, and
// small on purpose: a reviewer can check each line against the contracts.
const issuerABI = `[
 {"type":"event","name":"RoleGranted","inputs":[{"name":"role","type":"bytes32","indexed":true},{"name":"account","type":"address","indexed":true},{"name":"sender","type":"address","indexed":true}]},
 {"type":"event","name":"RoleRevoked","inputs":[{"name":"role","type":"bytes32","indexed":true},{"name":"account","type":"address","indexed":true},{"name":"sender","type":"address","indexed":true}]},
 {"type":"event","name":"OwnershipTransferStarted","inputs":[{"name":"previousOwner","type":"address","indexed":true},{"name":"newOwner","type":"address","indexed":true}]},
 {"type":"event","name":"OwnershipTransferred","inputs":[{"name":"previousOwner","type":"address","indexed":true},{"name":"newOwner","type":"address","indexed":true}]},
 {"type":"event","name":"CallScheduled","inputs":[{"name":"id","type":"bytes32","indexed":true},{"name":"index","type":"uint256","indexed":true},{"name":"target","type":"address","indexed":false},{"name":"value","type":"uint256","indexed":false},{"name":"data","type":"bytes","indexed":false},{"name":"predecessor","type":"bytes32","indexed":false},{"name":"delay","type":"uint256","indexed":false}]},
 {"type":"event","name":"CallExecuted","inputs":[{"name":"id","type":"bytes32","indexed":true},{"name":"index","type":"uint256","indexed":true},{"name":"target","type":"address","indexed":false},{"name":"value","type":"uint256","indexed":false},{"name":"data","type":"bytes","indexed":false}]},
 {"type":"event","name":"Cancelled","inputs":[{"name":"id","type":"bytes32","indexed":true}]},
 {"type":"event","name":"MinDelayChange","inputs":[{"name":"oldDuration","type":"uint256","indexed":false},{"name":"newDuration","type":"uint256","indexed":false}]},
 {"type":"event","name":"Transfer","inputs":[{"name":"from","type":"address","indexed":true},{"name":"to","type":"address","indexed":true},{"name":"value","type":"uint256","indexed":false}]},
 {"type":"event","name":"Subscribed","inputs":[{"name":"token","type":"address","indexed":true},{"name":"recipient","type":"address","indexed":true},{"name":"amount","type":"uint256","indexed":false}]},
 {"type":"event","name":"Redeemed","inputs":[{"name":"token","type":"address","indexed":true},{"name":"beneficiary","type":"address","indexed":true},{"name":"amount","type":"uint256","indexed":false}]},
 {"type":"event","name":"AddressWhitelisted","inputs":[{"name":"account","type":"address","indexed":true}]},
 {"type":"event","name":"AddressRemovedFromWhitelist","inputs":[{"name":"account","type":"address","indexed":true}]},
 {"type":"event","name":"DailyCapUpdated","inputs":[{"name":"token","type":"address","indexed":true},{"name":"cap","type":"uint256","indexed":false}]},
 {"type":"event","name":"AnswerUpdated","inputs":[{"name":"current","type":"int256","indexed":true},{"name":"roundId","type":"uint256","indexed":true},{"name":"updatedAt","type":"uint256","indexed":false}]},
 {"type":"event","name":"EmergencyAnswerUpdated","inputs":[{"name":"answer","type":"int256","indexed":true},{"name":"roundId","type":"uint256","indexed":true},{"name":"previousAnswer","type":"int256","indexed":false},{"name":"nonce","type":"uint256","indexed":false}]},
 {"type":"event","name":"StalenessThresholdUpdated","inputs":[{"name":"oldSeconds","type":"uint256","indexed":false},{"name":"newSeconds","type":"uint256","indexed":false}]},
 {"type":"event","name":"AnswerRangeUpdated","inputs":[{"name":"minAnswer","type":"uint256","indexed":false},{"name":"maxAnswer","type":"uint256","indexed":false}]},
 {"type":"event","name":"UpstreamOracleUpdated","inputs":[{"name":"previousOracle","type":"address","indexed":true},{"name":"newOracle","type":"address","indexed":true}]},
 {"type":"event","name":"SanctionsListUpdated","inputs":[{"name":"newSanctionsList","type":"address","indexed":true}]},
 {"type":"event","name":"SanctionedAddressesAdded","inputs":[{"name":"addrs","type":"address[]","indexed":false}]},
 {"type":"event","name":"SanctionedAddressesRemoved","inputs":[{"name":"addrs","type":"address[]","indexed":false}]},
 {"type":"event","name":"ForwardingOracleUpdated","inputs":[{"name":"previous","type":"address","indexed":true},{"name":"next","type":"address","indexed":true}]},
 {"type":"event","name":"Paused","inputs":[{"name":"account","type":"address","indexed":false}]},
 {"type":"event","name":"Unpaused","inputs":[{"name":"account","type":"address","indexed":false}]},
 {"type":"event","name":"TokenDeployed","inputs":[{"name":"token","type":"address","indexed":true},{"name":"navFeed","type":"address","indexed":true},{"name":"isinKey","type":"bytes32","indexed":true},{"name":"forwarder","type":"address","indexed":false},{"name":"issuanceManager","type":"address","indexed":false},{"name":"isin","type":"string","indexed":false}]},
 {"type":"event","name":"DocumentUpdated","inputs":[{"name":"name","type":"bytes32","indexed":true},{"name":"uri","type":"string","indexed":false},{"name":"documentHash","type":"bytes32","indexed":false}]},
 {"type":"event","name":"DocumentRemoved","inputs":[{"name":"name","type":"bytes32","indexed":true},{"name":"uri","type":"string","indexed":false},{"name":"documentHash","type":"bytes32","indexed":false}]},
 {"type":"event","name":"Upgraded","inputs":[{"name":"implementation","type":"address","indexed":true}]},

 {"type":"function","name":"hasRole","stateMutability":"view","inputs":[{"name":"role","type":"bytes32"},{"name":"account","type":"address"}],"outputs":[{"type":"bool"}]},
 {"type":"function","name":"owner","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
 {"type":"function","name":"getMinDelay","stateMutability":"view","inputs":[],"outputs":[{"type":"uint256"}]},
 {"type":"function","name":"totalSupply","stateMutability":"view","inputs":[],"outputs":[{"type":"uint256"}]},
 {"type":"function","name":"balanceOf","stateMutability":"view","inputs":[{"name":"a","type":"address"}],"outputs":[{"type":"uint256"}]},
 {"type":"function","name":"latestRoundData","stateMutability":"view","inputs":[],"outputs":[{"name":"roundId","type":"uint80"},{"name":"answer","type":"int256"},{"name":"startedAt","type":"uint256"},{"name":"updatedAt","type":"uint256"},{"name":"answeredInRound","type":"uint80"}]},
 {"type":"function","name":"stalenessSeconds","stateMutability":"view","inputs":[],"outputs":[{"type":"uint256"}]},
 {"type":"function","name":"emergencyUpdater","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
 {"type":"function","name":"rangeGovernor","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
 {"type":"function","name":"upstreamOracle","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
 {"type":"function","name":"sanctionsList","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
 {"type":"function","name":"forwardingOracle","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
 {"type":"function","name":"symbol","stateMutability":"view","inputs":[],"outputs":[{"type":"string"}]},
 {"type":"function","name":"isSanctioned","stateMutability":"view","inputs":[{"name":"addr","type":"address"}],"outputs":[{"type":"bool"}]},
 {"type":"function","name":"addToSanctionsList","stateMutability":"nonpayable","inputs":[{"name":"addrs","type":"address[]"}],"outputs":[]},
 {"type":"function","name":"removeFromSanctionsList","stateMutability":"nonpayable","inputs":[{"name":"addrs","type":"address[]"}],"outputs":[]}
]`

var ABI = func() abi.ABI {
	a, err := abi.JSON(strings.NewReader(issuerABI))
	if err != nil {
		panic(err)
	}
	return a
}()

// Role returns the AccessControl role id for a role name. DEFAULT_ADMIN_ROLE
// is the zero hash; every other role is keccak256 of its name.
func Role(name string) [32]byte {
	if name == "DEFAULT_ADMIN_ROLE" {
		return [32]byte{}
	}
	return crypto.Keccak256Hash([]byte(name))
}

var roleNames = map[[32]byte]string{}

func init() {
	for _, n := range []string{
		"DEFAULT_ADMIN_ROLE", "MINTER_ROLE", "BURNER_ROLE", "PAUSER_ROLE", "DOCUMENT_ROLE",
		"WHITELIST_ADMIN_ROLE", "SUBSCRIBER_ROLE", "REDEEMER_ROLE", "REGISTRAR_ROLE",
		"ISSUANCE_PAUSER_ROLE", "SANCTIONS_UPDATER_ROLE", "QUOTE_SIGNER_ROLE",
		"TREASURER_ROLE", "ALLOWLIST_ADMIN_ROLE", "PROPOSER_ROLE", "EXECUTOR_ROLE",
		"CANCELLER_ROLE", "TIMELOCK_ADMIN_ROLE",
	} {
		roleNames[Role(n)] = n
	}
}

// RoleName maps a role id back to its name, or hex if unknown.
func RoleName(id [32]byte) string {
	if n, ok := roleNames[id]; ok {
		return n
	}
	return "0x" + hex.EncodeToString(id[:])
}
