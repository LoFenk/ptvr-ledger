package credit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/types"
)

const maxTransactions = 256

// Application publishes immutable snapshots. Only Commit may advance the
// visible state. A crash before the atomic rename leaves the old height for
// CometBFT's normal block replay handshake.
type Application struct {
	abci.BaseApplication
	mu         sync.RWMutex
	chain      string
	validators ID
	path       string
	current    *State
	pending    *State
}

var _ abci.Application = (*Application)(nil)

type snapshot struct {
	State *State
	Root  []byte
}

func Open(dir string, g Genesis) (*Application, error) {
	initial, err := g.Initial()
	if err != nil {
		return nil, err
	}
	a := &Application{chain: g.Chain, validators: g.Validators, path: filepath.Join(dir, "credits.json"), current: initial}
	raw, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	var disk snapshot
	if err = json.Unmarshal(raw, &disk); err != nil {
		return nil, err
	}
	s := disk.State
	if s == nil || s.Height < 1 || s.Network != initial.Network || s.Supply != initial.Supply ||
		s.Accounts == nil || s.Locks == nil || s.Paid == nil || s.checkSupply() != nil || !bytes.Equal(s.Root(), disk.Root) {
		return nil, errors.New("inconsistent snapshot or wrong network")
	}
	a.current = s
	return a, nil
}

func (a *Application) committed() *State {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.current
}
func (a *Application) Snapshot() *State { return a.committed().clone() }

func (a *Application) Info(context.Context, *abci.RequestInfo) (*abci.ResponseInfo, error) {
	s := a.committed()
	r := &abci.ResponseInfo{Data: "ptvr-test-credits", Version: "1", AppVersion: 1, LastBlockHeight: s.Height}
	if s.Height > 0 {
		r.LastBlockAppHash = s.Root()
	}
	return r, nil
}

func (a *Application) InitChain(_ context.Context, req *abci.RequestInitChain) (*abci.ResponseInitChain, error) {
	s := a.committed()
	var network ID
	if req.ChainId != a.chain || req.InitialHeight != 1 || s.Height != 0 ||
		json.Unmarshal(req.AppStateBytes, &network) != nil || network != s.Network {
		return nil, errors.New("genesis mismatch")
	}
	vals, err := types.PB2TM.ValidatorUpdates(req.Validators)
	if err != nil || len(vals) != 4 {
		return nil, errors.New("expected four validators")
	}
	unique := map[string]bool{}
	for _, v := range vals {
		if v.VotingPower != 1 || unique[string(v.Address)] {
			return nil, errors.New("invalid validator power or duplicate validator")
		}
		unique[string(v.Address)] = true
	}
	if !bytes.Equal(types.NewValidatorSet(vals).Hash(), a.validators[:]) {
		return nil, errors.New("unexpected validators")
	}
	return &abci.ResponseInitChain{AppHash: s.Root()}, nil
}

func (a *Application) CheckTx(_ context.Context, req *abci.RequestCheckTx) (*abci.ResponseCheckTx, error) {
	// Admission is advisory. Proposal and execution must independently recheck
	// in block order so two mempool entries cannot both spend one balance.
	if err := a.committed().next().apply(req.Tx); err != nil {
		return &abci.ResponseCheckTx{Code: 1, Log: err.Error()}, nil
	}
	return &abci.ResponseCheckTx{}, nil
}

func (a *Application) PrepareProposal(_ context.Context, req *abci.RequestPrepareProposal) (*abci.ResponsePrepareProposal, error) {
	s := a.committed().next()
	r := &abci.ResponsePrepareProposal{}
	limit := req.MaxTxBytes
	for _, tx := range req.Txs {
		if len(r.Txs) >= maxTransactions {
			break
		}
		if int64(len(tx)) > limit || s.apply(tx) != nil {
			continue
		}
		limit -= int64(len(tx))
		r.Txs = append(r.Txs, tx)
	}
	return r, nil
}

func execute(base *State, height int64, txs [][]byte) (*State, error) {
	if height != base.Height+1 || len(txs) > maxTransactions {
		return nil, errors.New("bad block height or size")
	}
	n := base.next()
	for i, raw := range txs {
		if err := n.apply(raw); err != nil {
			return nil, fmt.Errorf("transaction %d: %w", i, err)
		}
	}
	return n, n.checkSupply()
}

func (a *Application) ProcessProposal(_ context.Context, req *abci.RequestProcessProposal) (*abci.ResponseProcessProposal, error) {
	status := abci.ResponseProcessProposal_ACCEPT
	if _, err := execute(a.committed(), req.Height, req.Txs); err != nil {
		status = abci.ResponseProcessProposal_REJECT
	}
	return &abci.ResponseProcessProposal{Status: status}, nil
}
func (a *Application) FinalizeBlock(_ context.Context, req *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != nil {
		return nil, errors.New("pending commit")
	}
	n, err := execute(a.current, req.Height, req.Txs)
	if err != nil {
		return nil, err
	}
	results := make([]*abci.ExecTxResult, len(req.Txs))
	for i := range results {
		results[i] = &abci.ExecTxResult{}
	}
	a.pending = n
	return &abci.ResponseFinalizeBlock{TxResults: results, AppHash: n.Root()}, nil
}

func writeSnapshot(path string, s *State) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(snapshot{s, s.Root()}); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (a *Application) Commit(context.Context, *abci.RequestCommit) (*abci.ResponseCommit, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		return nil, errors.New("no pending block")
	}
	if err := writeSnapshot(a.path, a.pending); err != nil {
		return nil, err
	}
	a.current, a.pending = a.pending, nil
	return &abci.ResponseCommit{}, nil
}
