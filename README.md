# issuer-watchtower

A watchtower, a sanctions keeper and a build sandbox for a tokenized-bond issuer, each tested by drills.

A well-designed issuer contract set makes most key compromises **slow or bounded**: a 48 h timelock on admin actions, a ±10 %/hour cap on NAV pushes, a daily mint cap, a whitelist on mint targets. "Slow" helps only if something notices within the window. This repo builds that something and tests it against a real contract set:

- **watchtower** (`cmd/watchtower`): reads the chain, and the off-chain records the contracts cannot see (broker settlements, custodian position, KYC, a second price source, the OFAC list), and pages when they disagree.
- **keeper** (`cmd/keeper`): a scheduled job that writes OFAC-listed EVM addresses into the on-chain sanctions mirror. It adds new designations at once, removes addresses cautiously, and refuses a feed it does not trust.
- **agentbox + cfgguard**: builds an AI agent's Rust change, which pulled in a hijacked crate, with nothing for its `build.rs` to steal or reach. A merge gate then flags the changes a reviewer is most likely to wave through.

The drills deploy the open-source contracts of [Gyld Finance](https://github.com/Gyld-Finance/gyld-contracts) (BUSL-1.1, non-production use) at a pinned commit on a local Anvil chain, with every role on its own key as in their role matrix (ARCHITECTURE.md §6.1). `stack/up.sh` fetches the upstream code; none of it is copied into this repo. Section numbers below refer to that ARCHITECTURE.md.

## Results

The drill numbers come from [`results/drill-20261206-234340.json`](results/drill-20261206-234340.json) and the sandbox numbers from [`results/agentbox-20261207.txt`](results/agentbox-20261207.txt). To reproduce, see [Run it](#run-it).

**Normal operations: no false pages.** The drill replays four weeks of scripted operations, from Thu 3 Dec 2026 to Fri 1 Jan 2027, in chain time, polling once an hour: 700 polls, 240 of them on weekends and market holidays. Over the 20 trading days there were 38 NAV pushes (two series on 19 days; the replay starts after 3 Dec's cut-off), including the Christmas Eve and New Year's Eve early closes, plus 10 subscriptions, 5 redemptions and 1 new authorised participant. **0 alerts.** The activity comes from a seeded script, and the script books each settled order, custody change and reference price in the same step as the chain action. So this shows the rules stay quiet on the normal patterns, holidays included. It does not model settlement lag, which a real deployment has to tune for (see [Scope and limits](#scope-and-limits)), and it is not a load test.

**Key compromise, outage and feed failure: 17 of 17 caught, with no unexpected alerts.**

| Scenario | Modeled on | Rules that page | Room left |
|---|---|---|---|
| Subscriber key mints 700,000 tokens with no settled order | Resolv USR, Mar 2026 | `mint-without-settlement`, `supply-exceeds-custody` | mint succeeded under the 1 M/day cap |
| Subscriber key mints 1,000 tokens (0.1 % of the cap) | sized to hide in normal volume | same two | |
| Redeemer key: an AP deposits, the redemption pays a different AP | audit FIND-015 | `redeem-attribution` | before the off-chain payout |
| Compliance key whitelists an address with no KYC | §6.3 | `whitelist-without-kyc` | before any mint to it |
| NAV key pushes +9.5 %, inside the 10 % band | §6.3, §11 | `nav-divergence` | contract blocks the next push for 60 min |
| NAV key widens the staleness window to 30 days, then stops pushing | D-22 | `config-change`, `nav-push-missed` (Fri 20:00 ET) | `isFresh()` still reads true |
| Governance key schedules `grantRole(MINTER_ROLE, attacker)` | StablR, May 2026 | `timelock-privileged-scheduled` | 48 h |
| Governance key schedules `upgradeToAndCall` on the IssuanceManager | §7.2 | `timelock-privileged-scheduled` | 48 h |
| Governance key hides the grant as the second call of a `scheduleBatch` | | `timelock-scheduled` (first call), `timelock-privileged-scheduled` (second) | 48 h |
| Keeper key removes an OFAC-listed address from the mirror | §6.3 | `sanctions-unlisted` | |
| Mirror admin grants itself the updater role | §18 #9 | `role-drift` | |
| Off-chain records endpoint down while the subscriber key mints and a grant is scheduled | | `truth-unavailable`, `mint-unverified`, `timelock-privileged-scheduled` | the chain-only rules keep working |
| Same outage; the endpoint then recovers | | the queued check turns `mint-unverified` into `mint-without-settlement` (+ `supply-exceeds-custody`) on the first poll after recovery | |
| Watchtower down while a mint and a grant land, then restarted | | `mint-without-settlement`, `timelock-privileged-scheduled` on the restart scan | |
| A third series deployed through the timelock, then an unbacked mint on it | §13.6 | `timelock-scheduled`, `series-deployed`, then `mint-without-settlement`, `custody-unknown`, `nav-unreadable` | the new series is watched without a config change |
| NAV pusher stops after Friday | §11.4 | `nav-push-missed` at Mon 20:00 ET; 0 pages in 48 weekend hours | |
| Holiday list runs out (chain time 2 Jan 2027, no push since 4 Dec) | | `calendar-not-covered`, and `nav-push-missed` from the fallback rule | |

In every live scenario the first alert came on the next poll (250 ms interval). That measures only the watchtower's own work on Anvil. On a real chain, add block time and the confirmation depth it waits for (`confirmations`, 12 in the example config).

**Sanctions keeper: no feed problem unlists anyone.** It ran against the real OFAC SDN list published 2 Dec 2026 (127 EVM addresses). The watchtower keeps its own copy of the OFAC list, separate from the keeper's feed, so a corrupted feed reaches only the keeper.

| Feed | Keeper | On-chain writes | Mirror after | Watchtower |
|---|---|---|---|---|
| Download truncated at 40 % | refused: unparseable | 0 | 127/127 still sanctioned | quiet |
| Format change renames the crypto id type | refused: EVM count 127 → 0 | 0 | 127/127 | quiet |
| Older publication served | refused: rollback | 0 | 127/127 | quiet |
| 8 % of addresses missing (under the 10 % refusal line) | 10 held, 0 removed | 0 | 127/127 | quiet |
| Same feed, keeper with its safety checks switched off | 10 removed | 10 | 117/127 | **10 × `sanctions-unlisted`** |
| One genuine delisting | held at +7 d, removed at +14 d | 1 | removed | quiet |
| One new designation | added in the same run | 1 | added | quiet |

The unit tests (`internal/keeper`) also cover these guards: a publication dated after the fetch time is refused, more than 25 new addresses in one run is refused after the first run, and a removal needs two publications **and** 72 h of absence. `cmd/keeper` will not start without its state file unless told `-init`, because a lost state file would silently reset the rollback and drop guards.

**Agent build sandbox.** An agent's change added a dependency whose `build.rs` acts like the Aug 2026 `arrayref`/`proc-macro1` payload and the May 2026 Mini Shai-Hulud persistence. The fixture records only *whether* each step worked; it sends no secret values.

| `build.rs` tries to | Agent on a dev box | agentbox |
|---|---|---|
| read secret env vars | 3 found | 0 |
| read `~/.aws/credentials` | read | absent |
| phone home | canary hit | blocked (no network) |
| write a `.claude/settings.json` SessionStart hook into the checkout | written | blocked (checkout mounted read-only) |
| write a hook into `$HOME` | written | written to a throwaway tmpfs, gone with the container |
| build still works | yes | yes (fetch with network and no secrets, then build offline) |

`cfgguard` on the change flags the repo hook (`agent-config`), the new `build.rs` (`build-time-code`) and the path dependency (`new-dependency`). It parses `Cargo.toml` and `Cargo.lock` rather than the diff text, so it also catches a crate added to an existing table, a `package =` rename, git and path sources, `[patch]`/`[replace]` overrides, and every new lockfile entry from a registry or git, including a new version of an allowed crate (the `arrayref` case). Edits to a custom build script or to a proc-macro crate's source count as build-time code. It also lists ignored agent config files (`.claude/settings.local.json`), git hooks (including a `core.hooksPath`), and protected paths (mint, limits, keys) that need a second human reviewer. It runs git on the untrusted checkout with fsmonitor, external diff and textconv switched off.

## What the watchtower checks

| Rule | Severity | Why it exists |
|---|---|---|
| `role-drift`, `role-missing`, `owner-drift` | critical | The role matrix is data ([`config/watch.example.yaml`](config/watch.example.yaml)). Grants page as they happen. At first start, history is replayed and any holder the matrix does not allow pages. Every 30 polls the listed holders are re-read with `hasRole`, and the deployer must hold none of the matrix roles (§13.1). A series deployment transaction is judged by the roles it leaves behind. |
| `fixed-value-changed`, `sanctions-not-screening` | critical | Values set once at deployment are re-read: each feed's `emergencyUpdater` and `rangeGovernor`, each token's `sanctionsList`, each forwarder's `upstreamOracle`, the mirror's `forwardingOracle`. A known-listed probe address must read as sanctioned through every token's oracle; a failed read is an error, not a finding. |
| `timelock-privileged-scheduled`, `timelock-privileged-pending`, `timelock-short-delay` | critical | Pages when a proposal is scheduled, not when it executes, and decodes the call (`grantRole MINTER_ROLE -> attacker`) so the 48 h are spent deciding, not reading calldata. Batches are checked call by call. Pages again 6 h before the ETA, and at first start for every privileged call still pending. |
| `mint-without-settlement` | critical | "Mint only after the broker reports Settled" is enforced in the backend, not on-chain (§2). Every `Subscribed` must match a settled order, once. |
| `supply-exceeds-custody`, `custody-unknown` | critical / high | The 1:1 backing, checked every poll: `totalSupply` ≤ the custodied position. |
| `redeem-attribution` | critical | `beneficiary` is a call argument (FIND-015). Each redemption must use up one deposit of the same amount from the address it pays. |
| `whitelist-without-kyc`, `whitelist-removed` | critical / high | A whitelisted address becomes a legal mint target; a removed one can no longer subscribe or be paid. |
| `nav-divergence`, `nav-unverified` | critical / high | Each push is compared with a second price source (default limit 100 bps), so the first step of a 10 %/h walk pages. A reference older than 26 h cannot vouch for a push. |
| `nav-push-missed`, `nav-unreadable` | high | Uses `updatedAt`, not `isFresh()`, with a SIFMA holiday calendar: pages on a missed trading-day push (cut-off + 3 h), never on a weekend or listed holiday (§11.4). |
| `calendar-not-covered` | high | Past the last published holiday date, the push check falls back to weekdays minus the listed holidays, and says so until the list is extended. |
| `sanctions-unlisted`, `sanctions-non-ofac-add` | critical / high | Mirror changes are compared with the watchtower's own copy of the OFAC list (`ofac_source`), not the keeper's. An add that OFAC does not list freezes a holder: it may be a UN or EU designation, so it pages for the source. An empty or unreadable list pages `ofac-unavailable` instead of passing every change. |
| `upgrade`, `oracle-repointed`, `mint-outside-issuance`, `config-change`, `series-deployed` | critical / high | Proxy upgrades outside a timelock execution, forwarder or sanctions-oracle swaps, pauses, cap, range and document changes, and new series (watched from the block they appear). |
| `truth-unavailable`, `*-unverified`, `rpc-stale`, `watchtower-state-error`, `watchtower-error` | high / critical | The watchtower's own inputs. An unreadable records endpoint pages, the rules that need it page "unverified", and their checks are queued and run when it is back. A head older than `max_head_age` means every time-based rule is frozen. A cursor that cannot be saved pages; a corrupt one stops start-up. |

Restarts: the block cursor is saved after every poll (`state_path`). Blocks that land while the watchtower is down are checked, and page, on the next start. Reorgs: only blocks `confirmations` deep are scanned for events (state reads use the latest block).

## Run it

Requirements: Docker. Everything else runs in containers.

```sh
./stack/up.sh                       # Anvil + the upstream contracts, production-shaped roles, 48 h timelock
curl -sSL -o data/SDN.XML https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML
docker run --rm --network iw -v $PWD:/src -w /src golang:1.26 go run ./cmd/drill   # replay, attacks, keeper, standalone
./agentbox/run.sh                   # build sandbox + cfgguard
docker run --rm -v $PWD:/src -w /src golang:1.26 go test ./...
```

Each full drill run needs a fresh stack, because the drill writes to the chain. The `standalone` part runs the watchtower as it runs outside the drill (YAML config, off-chain records over HTTP, JSON-line alerts) and writes the config it used.

The deploy script uses a 0 s timelock delay only while it sets the stack up, as the upstream dev deploy does on Anvil, then raises it to 48 h and the deployer gives up every role. The watchtower would page on both if it saw them live.

## Design notes

- **The truth must not share a failure with what it checks.** Settled orders, the custodian position and the reference price come from systems the minting key cannot write. If one key can write both the mint and the order book, the reconciliation proves nothing. For the same reason the watchtower fetches the OFAC list itself (`ofac_source`) instead of reading the keeper's state or the issuer backend, and the drill keeps the two views separate.
- **Adds and removals are not symmetric.** A missed designation is a breach from the moment it is published. A wrong removal lets a designated address move tokens. So the keeper adds at once and removes slowly, at most 10 per run.
- **Fail loud.** A refused keeper run, an unreadable records endpoint or OFAC list, a stale RPC node, a cursor that cannot be saved and a calendar that has run out all page. None of them is skipped silently. The one thing the watchtower cannot report is its own death: run it under a supervisor with an external dead-man check (for example on the cursor file's age).

## Scope and limits

- Not covered yet: `GyldAtomicSwap` (the drill stack does not deploy it), and the per-day subscription and redemption totals against `dailyCap`.
- `ISSUANCE_PAUSER_ROLE` is granted to its own key in the drill; §6.1 does not list a holder for it.
- One chain, polling `eth_getLogs`. Set `start_block` to the deployment block; at first start the whole history from there is replayed.
- The off-chain records are an interface (`internal/offchain`) with an in-memory implementation. Wiring it to a real backend, custodian statement and pricing vendor is integration work this repo does not do. `Book.ServeHTTP` is for the drill only: it is unauthenticated and serves the KYC list. A real records endpoint needs mTLS or signed responses.
- Settlement lag: the reconciliation rules assume the backend books an order, custody change or price before or with the chain action. A real flow where custody lands later needs a tolerance window on `supply-exceeds-custody`; the drill does not model it.
- Alerts go to stdout as JSON lines; routing them to a pager is left to the deployment. Transaction-tied alerts page once; standing conditions page again every `renotify`.
- The keeper signs with a key from the environment. In production that key belongs in a KMS-backed signer.

## Prior art

[OpenZeppelin Monitor](https://github.com/OpenZeppelin/openzeppelin-monitor), Forta, Hypernative and Tenderly alerts watch contracts for events and conditions; Chainlink Proof of Reserve and Secure Mint check backing on-chain. This repo differs in what it compares: issuer-side records (settled orders, custody, KYC, a second NAV source) against one issuer's role matrix and operating calendar. For the build side, [cargo-deny](https://github.com/EmbarkStudios/cargo-deny), [cargo-vet](https://github.com/mozilla/cargo-vet), cackle and StepSecurity Harden-Runner cover advisories, audits, per-crate permissions and CI egress; cfgguard only routes risky diffs to a human. The Chainalysis sanctions oracle is a vendor alternative to the keeper; the mirror can forward to such an oracle (§5.6).
