// Command keeper runs one sanctions sync: fetch OFAC's SDN.XML, apply it to
// the on-chain mirror under the guards in internal/keeper, save state, exit.
// Run it from a scheduler (cron, a Kubernetes CronJob) every few hours.
//
// Exit status: 0 applied (or nothing to do), 1 refused (page someone),
// 2 error. The signing key comes from the environment, never a flag; in
// production it belongs in a KMS-backed signer, not a variable.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/shanurwan/issuer-watchtower/internal/chain"
	"github.com/shanurwan/issuer-watchtower/internal/keeper"
	"github.com/shanurwan/issuer-watchtower/internal/ofac"
)

const sdnURL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"

func main() {
	rpc := flag.String("rpc", "http://127.0.0.1:8545", "chain RPC")
	mirror := flag.String("mirror", "", "SanctionsOracleMirror address")
	src := flag.String("sdn", sdnURL, "SDN.XML URL or local path")
	statePath := flag.String("state", "keeper-state.json", "keeper state file")
	keyEnv := flag.String("key-env", "KEEPER_KEY", "environment variable holding the SANCTIONS_UPDATER_ROLE key")
	dry := flag.Bool("dry-run", false, "report what would change, write nothing")
	initState := flag.Bool("init", false, "create a new state file (first run only)")
	maxAdds := flag.Int("max-adds", keeper.DefaultOptions().MaxAdds, "refuse a publication adding more addresses than this")
	flag.Parse()

	if err := run(*rpc, *mirror, *src, *statePath, os.Getenv(*keyEnv), *dry, *initState, *maxAdds); err != nil {
		var r keeper.Refusal
		if errors.As(err, &r) {
			fmt.Fprintln(os.Stderr, "keeper: REFUSED:", r.Reason)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "keeper:", err)
		os.Exit(2)
	}
}

func run(rpc, mirror, src, statePath, key string, dry, initState bool, maxAdds int) error {
	if !common.IsHexAddress(mirror) {
		return fmt.Errorf("-mirror: %q is not an address", mirror)
	}
	if key == "" {
		return errors.New("no signing key in the environment")
	}
	l, err := ofac.Fetch(src)
	if err != nil {
		return err
	}
	c, err := chain.Dial(rpc)
	if err != nil {
		return err
	}
	s, err := chain.NewSigner(c, key)
	if err != nil {
		return err
	}
	// The state holds the rollback, drop and absence guards. A missing file
	// would silently reset them, so only -init may start from nothing; a
	// CronJob must keep it on a persistent volume.
	_, statErr := os.Stat(statePath)
	switch {
	case os.IsNotExist(statErr) && !initState:
		return fmt.Errorf("state file %s missing; refusing to run without its guards (use -init on the first run)", statePath)
	case statErr == nil && initState:
		return fmt.Errorf("-init given but %s already exists", statePath)
	}
	st, err := keeper.LoadState(statePath)
	if err != nil {
		return err
	}
	o := keeper.DefaultOptions()
	o.DryRun = dry
	o.MaxAdds = maxAdds
	rep, err := keeper.Sync(l, st, chain.Mirror{C: c, S: s, At: common.HexToAddress(mirror)}, o, time.Now())
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
	if err != nil {
		return err
	}
	if dry {
		return nil
	}
	return st.Save(statePath)
}
