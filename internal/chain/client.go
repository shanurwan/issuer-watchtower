package chain

import (
	"context"
	"fmt"
	"math/big"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Client is the read side: logs, views and block times.
type Client struct {
	*ethclient.Client
	times map[uint64]time.Time
}

func Dial(url string) (*Client, error) {
	c, err := ethclient.Dial(url)
	if err != nil {
		return nil, err
	}
	return &Client{Client: c, times: map[uint64]time.Time{}}, nil
}

// BlockTime returns a block's timestamp, cached.
func (c *Client) BlockTime(ctx context.Context, n uint64) (time.Time, error) {
	if t, ok := c.times[n]; ok {
		return t, nil
	}
	h, err := c.HeaderByNumber(ctx, new(big.Int).SetUint64(n))
	if err != nil {
		return time.Time{}, err
	}
	t := time.Unix(int64(h.Time), 0).UTC()
	if len(c.times) > 10000 {
		c.times = map[uint64]time.Time{}
	}
	c.times[n] = t
	return t, nil
}

// Head returns the latest block number and its timestamp ("chain now").
func (c *Client) Head(ctx context.Context) (uint64, time.Time, error) {
	h, err := c.HeaderByNumber(ctx, nil)
	if err != nil {
		return 0, time.Time{}, err
	}
	return h.Number.Uint64(), time.Unix(int64(h.Time), 0).UTC(), nil
}

func (c *Client) Logs(ctx context.Context, from, to uint64, addrs []common.Address) ([]types.Log, error) {
	return c.FilterLogs(ctx, ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(from),
		ToBlock:   new(big.Int).SetUint64(to),
		Addresses: addrs,
	})
}

// View calls a view function and returns its decoded outputs.
func (c *Client) View(ctx context.Context, to common.Address, method string, args ...any) ([]any, error) {
	data, err := ABI.Pack(method, args...)
	if err != nil {
		return nil, err
	}
	out, err := c.CallContract(ctx, ethereum.CallMsg{To: &to, Data: data}, nil)
	if err != nil {
		return nil, fmt.Errorf("%s on %s: %w", method, to.Hex(), err)
	}
	return ABI.Unpack(method, out)
}

func (c *Client) HasRole(ctx context.Context, on common.Address, role string, who common.Address) (bool, error) {
	out, err := c.View(ctx, on, "hasRole", Role(role), who)
	if err != nil {
		return false, err
	}
	return out[0].(bool), nil
}

// Addr calls a view that returns one address.
func (c *Client) Addr(ctx context.Context, on common.Address, method string) (common.Address, error) {
	out, err := c.View(ctx, on, method)
	if err != nil {
		return common.Address{}, err
	}
	return out[0].(common.Address), nil
}

func (c *Client) Owner(ctx context.Context, on common.Address) (common.Address, error) {
	out, err := c.View(ctx, on, "owner")
	if err != nil {
		return common.Address{}, err
	}
	return out[0].(common.Address), nil
}

func (c *Client) Uint(ctx context.Context, on common.Address, method string, args ...any) (*big.Int, error) {
	out, err := c.View(ctx, on, method, args...)
	if err != nil {
		return nil, err
	}
	return out[0].(*big.Int), nil
}

// LatestNAV returns the feed's answer (8 decimals) and its updatedAt.
func (c *Client) LatestNAV(ctx context.Context, feed common.Address) (*big.Int, time.Time, error) {
	out, err := c.View(ctx, feed, "latestRoundData")
	if err != nil {
		return nil, time.Time{}, err
	}
	return out[1].(*big.Int), time.Unix(out[3].(*big.Int).Int64(), 0).UTC(), nil
}
