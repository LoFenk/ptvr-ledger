package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	cmed "github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	"github.com/cometbft/cometbft/rpc/client/local"
	"github.com/cometbft/cometbft/types"
	"ptvr.local/ledger/credit"
)

type replica struct {
	config *cfg.Config
	key    *p2p.NodeKey
	app    *credit.Application
	node   *node.Node
}
type cluster struct {
	genesis    credit.Genesis
	validators *types.ValidatorSet
	pubkeys    [4]credit.ID
	replicas   [4]replica
}

// Each node has its own WAL, signer and block database. The harness never
// exposes RPC or ABCI ports. The four P2P listeners are IPv4 loopback only.
func newCluster(dir string, opening map[credit.ID]uint64) (*cluster, error) {
	c := new(cluster)
	var peers []string
	var held []net.Listener
	defer func() {
		for _, l := range held {
			l.Close()
		}
	}()
	doc := types.GenesisDoc{GenesisTime: time.Now().UTC(), InitialHeight: 1}
	var vals []*types.Validator
	for i := range c.replicas {
		home := filepath.Join(dir, fmt.Sprintf("node-%d", i))
		for _, sub := range []string{"config", "data"} {
			if err := os.MkdirAll(filepath.Join(home, sub), 0700); err != nil {
				return nil, err
			}
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		held = append(held, listener)
		conf := cfg.DefaultConfig().SetRoot(home)
		conf.Moniker = fmt.Sprintf("ptvr-lab-%d", i)
		conf.RPC.ListenAddress = ""
		conf.RPC.GRPCListenAddress = ""
		conf.P2P.ListenAddress = "tcp://" + listener.Addr().String()
		conf.P2P.PexReactor = false
		conf.P2P.AllowDuplicateIP = true
		conf.P2P.AddrBookStrict = false
		conf.TxIndex.Indexer = "null"
		conf.Mempool.MaxTxBytes = 2048
		conf.Mempool.Size = 512
		conf.Consensus.TimeoutCommit = 350 * time.Millisecond
		conf.Consensus.TimeoutPropose = 600 * time.Millisecond
		conf.Consensus.TimeoutPrevote = 250 * time.Millisecond
		conf.Consensus.TimeoutPrecommit = 250 * time.Millisecond
		if err := conf.ValidateBasic(); err != nil {
			return nil, err
		}
		key, err := p2p.LoadOrGenNodeKey(conf.NodeKeyFile())
		if err != nil {
			return nil, err
		}
		peers = append(peers, fmt.Sprintf("%s@%s", key.ID(), listener.Addr()))
		pv := privval.GenFilePV(conf.PrivValidatorKeyFile(), conf.PrivValidatorStateFile())
		pv.Save()
		pub, err := pv.GetPubKey()
		if err != nil {
			return nil, err
		}
		c.pubkeys[i] = credit.ID(pub.Bytes())
		vals = append(vals, types.NewValidator(pub, 1))
		doc.Validators = append(doc.Validators, types.GenesisValidator{Address: pub.Address(), PubKey: pub, Power: 1, Name: conf.Moniker})
		c.replicas[i] = replica{config: conf, key: key}
	}
	c.validators = types.NewValidatorSet(vals)
	doc.ChainID = fmt.Sprintf("ptvr-lab-%x", c.validators.Hash()[:10])
	c.genesis = credit.Genesis{Chain: doc.ChainID, Validators: credit.ID(c.validators.Hash()), Opening: opening}
	s, err := c.genesis.Initial()
	if err != nil {
		return nil, err
	}
	doc.AppState, err = json.Marshal(s.Network)
	if err != nil {
		return nil, err
	}
	if err = doc.ValidateAndComplete(); err != nil {
		return nil, err
	}
	for i, r := range c.replicas {
		var other []string
		for j, peer := range peers {
			if i != j {
				other = append(other, peer)
			}
		}
		r.config.P2P.PersistentPeers = strings.Join(other, ",")
		if err = doc.SaveAs(r.config.GenesisFile()); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *cluster) start(i int) error {
	r := &c.replicas[i]
	if r.node != nil {
		return errors.New("replica already running")
	}
	conf := r.config
	app, err := credit.Open(conf.DBDir(), c.genesis)
	if err != nil {
		return err
	}
	pv := privval.LoadFilePV(conf.PrivValidatorKeyFile(), conf.PrivValidatorStateFile())
	n, err := node.NewNode(conf, pv, r.key, proxy.NewLocalClientCreator(app),
		node.DefaultGenesisDocProviderFunc(conf), cfg.DefaultDBProvider, node.DefaultMetricsProvider(conf.Instrumentation), log.NewNopLogger())
	if err != nil {
		return err
	}
	if err = n.Start(); err != nil {
		return err
	}
	r.app, r.node = app, n
	return nil
}

func (c *cluster) stop(i int) error {
	r := &c.replicas[i]
	if r.node == nil {
		return nil
	}
	if err := r.node.Stop(); err != nil {
		return err
	}
	<-r.node.Quit()
	r.node = nil
	return nil
}
func (c *cluster) close() {
	for i := range c.replicas {
		_ = c.stop(i)
	}
}
func waitFor(label string, ready func() bool) error {
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", label)
}
func (c *cluster) broadcast(t credit.Transaction) error {
	r := c.replicas[0]
	res, err := local.New(r.node).BroadcastTxSync(context.Background(), t.Bytes())
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("transaction rejected: %s", res.Log)
	}
	return nil
}
func (c *cluster) submit(t credit.Transaction) error {
	if err := c.broadcast(t); err != nil {
		return err
	}
	return waitFor("transaction finality", func() bool {
		for _, v := range c.replicas {
			if v.node == nil {
				continue
			}
			s := v.app.Snapshot()
			switch t.Kind {
			case credit.Reserve:
				if _, ok := s.Locks[t.ID()]; !ok {
					return false
				}
			case credit.Close:
				if _, ok := s.Locks[t.Reservation]; ok {
					return false
				}
			case credit.Settle:
				if s.Paid[t.WindowID()] != t.ID() {
					return false
				}
			}
		}
		return true
	})
}

func validatorSet(keys [4]credit.ID) (*types.ValidatorSet, error) {
	seen := map[credit.ID]bool{}
	var vals []*types.Validator
	for _, key := range keys {
		if seen[key] || key == (credit.ID{}) {
			return nil, errors.New("invalid validator list")
		}
		seen[key] = true
		vals = append(vals, types.NewValidator(cmed.PubKey(append([]byte(nil), key[:]...)), 1))
	}
	return types.NewValidatorSet(vals), nil
}
func generate() ed25519.PrivateKey {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return key
}
