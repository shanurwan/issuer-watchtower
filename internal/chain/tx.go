package chain

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// WriteABI holds the state-changing calls the keeper and the drills make.
const writeABI = `[
 {"type":"function","name":"subscribe","inputs":[{"name":"token","type":"address"},{"name":"recipient","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[]},
 {"type":"function","name":"redeem","inputs":[{"name":"token","type":"address"},{"name":"beneficiary","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[]},
 {"type":"function","name":"addToWhitelist","inputs":[{"name":"account","type":"address"}],"outputs":[]},
 {"type":"function","name":"transfer","inputs":[{"name":"to","type":"address"},{"name":"value","type":"uint256"}],"outputs":[{"type":"bool"}]},
 {"type":"function","name":"updateAnswer","inputs":[{"name":"answer","type":"int256"}],"outputs":[]},
 {"type":"function","name":"setStalenessThreshold","inputs":[{"name":"newSeconds","type":"uint256"}],"outputs":[]},
 {"type":"function","name":"schedule","inputs":[{"name":"target","type":"address"},{"name":"value","type":"uint256"},{"name":"data","type":"bytes"},{"name":"predecessor","type":"bytes32"},{"name":"salt","type":"bytes32"},{"name":"delay","type":"uint256"}],"outputs":[]},
 {"type":"function","name":"scheduleBatch","inputs":[{"name":"targets","type":"address[]"},{"name":"values","type":"uint256[]"},{"name":"payloads","type":"bytes[]"},{"name":"predecessor","type":"bytes32"},{"name":"salt","type":"bytes32"},{"name":"delay","type":"uint256"}],"outputs":[]},
 {"type":"function","name":"execute","inputs":[{"name":"target","type":"address"},{"name":"value","type":"uint256"},{"name":"payload","type":"bytes"},{"name":"predecessor","type":"bytes32"},{"name":"salt","type":"bytes32"}],"outputs":[]},
 {"type":"function","name":"deployToken","inputs":[{"name":"name","type":"string"},{"name":"symbol","type":"string"},{"name":"isin","type":"string"},{"name":"maturityTimestamp","type":"uint256"},{"name":"operator","type":"address"},{"name":"issuanceManager","type":"address"},{"name":"navFeedOwner","type":"address"}],"outputs":[]},
 {"type":"function","name":"grantRole","inputs":[{"name":"role","type":"bytes32"},{"name":"account","type":"address"}],"outputs":[]},
 {"type":"function","name":"upgradeToAndCall","inputs":[{"name":"newImplementation","type":"address"},{"name":"data","type":"bytes"}],"outputs":[]},
 {"type":"function","name":"addToSanctionsList","inputs":[{"name":"addrs","type":"address[]"}],"outputs":[]},
 {"type":"function","name":"removeFromSanctionsList","inputs":[{"name":"addrs","type":"address[]"}],"outputs":[]}
]`

var WriteABI = func() abi.ABI {
	a, err := abi.JSON(strings.NewReader(writeABI))
	if err != nil {
		panic(err)
	}
	return a
}()

func Pack(method string, args ...any) []byte {
	b, err := WriteABI.Pack(method, args...)
	if err != nil {
		panic(fmt.Sprintf("pack %s: %v", method, err))
	}
	return b
}

// Signer sends transactions from one key and waits for them to be mined.
type Signer struct {
	c    *Client
	key  *ecdsa.PrivateKey
	Addr common.Address
	id   *big.Int
	// LastSent is when the node accepted the last transaction. On an
	// automining dev chain that is when it was mined.
	LastSent time.Time
}

func NewSigner(c *Client, hexKey string) (*Signer, error) {
	k, err := crypto.HexToECDSA(strings.TrimPrefix(hexKey, "0x"))
	if err != nil {
		return nil, err
	}
	id, err := c.ChainID(context.Background())
	if err != nil {
		return nil, err
	}
	return &Signer{c: c, key: k, Addr: crypto.PubkeyToAddress(k.PublicKey), id: id}, nil
}

// Send signs and sends a call and returns the mined receipt. A reverted
// transaction is an error.
func (s *Signer) Send(ctx context.Context, to common.Address, data []byte) (*types.Receipt, error) {
	nonce, err := s.c.PendingNonceAt(ctx, s.Addr)
	if err != nil {
		return nil, err
	}
	gas, err := s.c.EstimateGas(ctx, ethereum.CallMsg{From: s.Addr, To: &to, Data: data})
	if err != nil {
		return nil, fmt.Errorf("estimate (would revert?): %w", err)
	}
	tip := big.NewInt(1e9)
	head, err := s.c.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	fee := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: s.id, Nonce: nonce, GasTipCap: tip, GasFeeCap: fee,
		Gas: gas * 12 / 10, To: &to, Data: data})
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(s.id), s.key)
	if err != nil {
		return nil, err
	}
	if err := s.c.SendTransaction(ctx, signed); err != nil {
		return nil, err
	}
	s.LastSent = time.Now()
	for {
		r, err := s.c.TransactionReceipt(ctx, signed.Hash())
		if err == nil {
			if r.Status != types.ReceiptStatusSuccessful {
				return r, fmt.Errorf("tx %s reverted", signed.Hash().Hex())
			}
			return r, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Mirror adapts a sanctions mirror contract to keeper.Mirror.
type Mirror struct {
	C  *Client
	S  *Signer
	At common.Address
}

func (m Mirror) IsSanctioned(a common.Address) (bool, error) {
	out, err := m.C.View(context.Background(), m.At, "isSanctioned", a)
	if err != nil {
		return false, err
	}
	return out[0].(bool), nil
}

func (m Mirror) Forwarding() (bool, error) {
	out, err := m.C.View(context.Background(), m.At, "forwardingOracle")
	if err != nil {
		return false, err
	}
	return out[0].(common.Address) != (common.Address{}), nil
}

func (m Mirror) Add(a []common.Address) error {
	_, err := m.S.Send(context.Background(), m.At, Pack("addToSanctionsList", a))
	return err
}

func (m Mirror) Remove(a []common.Address) error {
	_, err := m.S.Send(context.Background(), m.At, Pack("removeFromSanctionsList", a))
	return err
}

// Anvil wraps the dev-chain controls the drills use to move time.
type Anvil struct{ C *Client }

func (a Anvil) call(ctx context.Context, out any, method string, args ...any) error {
	return a.C.Client.Client().CallContext(ctx, out, method, args...)
}

func (a Anvil) Snapshot(ctx context.Context) (string, error) {
	var id string
	return id, a.call(ctx, &id, "evm_snapshot")
}

func (a Anvil) Revert(ctx context.Context, id string) error {
	var ok bool
	if err := a.call(ctx, &ok, "evm_revert", id); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("evm_revert %s refused", id)
	}
	return nil
}

// MineAt mines an empty block with the given timestamp, so the next
// transaction lands after it.
func (a Anvil) MineAt(ctx context.Context, t time.Time) error {
	var r any
	return a.call(ctx, &r, "evm_mine", t.Unix())
}

// SetNextTime sets the timestamp of the next mined block.
func (a Anvil) SetNextTime(ctx context.Context, t time.Time) error {
	var r any
	return a.call(ctx, &r, "evm_setNextBlockTimestamp", t.Unix())
}
