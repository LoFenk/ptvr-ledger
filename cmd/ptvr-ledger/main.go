// ptvr-ledger is an isolated local consensus lab. It has no production wallets.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cometbft/cometbft/crypto/merkle"
	"github.com/cometbft/cometbft/types"
	"ptvr.local/ledger/credit"
)

type certificate struct {
	Genesis     credit.Genesis
	Keys        [4]credit.ID
	Transaction credit.Transaction
	StateHeight int64
	Header      *types.Header
	Commit      *types.Commit
	Proof       *merkle.Proof
}

func (p *certificate) verify(network, tx credit.ID) error {
	s, err := p.Genesis.Initial()
	if err != nil {
		return err
	}
	if s.Network != network || p.Transaction.ID() != tx {
		return errors.New("incorrect network or transaction")
	}
	vals, err := validatorSet(p.Keys)
	if err != nil {
		return err
	}
	return credit.VerifyPayment(p.Genesis, vals, p.Transaction, p.StateHeight, p.Header, p.Commit, p.Proof)
}
func (c *cluster) prove(tx credit.Transaction) (*certificate, error) {
	r := c.replicas[0]
	s := r.app.Snapshot()
	proof, err := s.PaymentProof(tx)
	if err != nil {
		return nil, err
	}
	// The root resulting from state H is signed in header H+1.
	h := s.Height + 1
	bs := r.node.BlockStore()
	if err = waitFor("next signed app hash", func() bool { return bs.Height() >= h }); err != nil {
		return nil, err
	}
	meta := bs.LoadBlockMeta(h)
	if meta == nil {
		return nil, errors.New("missing header")
	}
	commit := bs.LoadSeenCommit(h)
	if commit == nil {
		commit = bs.LoadBlockCommit(h)
	}
	p := &certificate{c.genesis, c.pubkeys, tx, s.Height, &meta.Header, commit, proof}
	return p, p.verify(s.Network, tx.ID())
}

func pay(c *cluster, buyer, publisher, seller ed25519.PrivateKey, feed string, w window) (*certificate, error) {
	s := c.replicas[0].app.Snapshot()
	id := credit.Public(buyer)
	stream := w.Stream
	r := credit.Transaction{Body: credit.Body{Kind: credit.Reserve, Network: s.Network, Buyer: id,
		Publisher: credit.Public(publisher), Stream: stream, Cap: w.cost(),
		Nonce: s.Accounts[id].Nonce + 1, Until: s.Height + 40}}
	r.SignBuyer(buyer)
	if err := c.submit(r); err != nil {
		return nil, fmt.Errorf("reserve: %w", err)
	}
	t := credit.Transaction{Body: credit.Body{Kind: credit.Settle, Network: s.Network, Buyer: id,
		Publisher: r.Publisher, Stream: stream, Reservation: r.ID()}}
	t.Window = w.Number
	t.Parts = w.Parts
	for i := range t.Parts {
		t.Parts[i].Seller = credit.Public(seller)
	}
	t.SignBuyer(buyer)
	t.SignPublisher(publisher)
	t.SignSeller(0, seller)
	t.SignSeller(1, seller)
	start := time.Now()
	if err := c.submit(t); err != nil {
		return nil, fmt.Errorf("settle: %w", err)
	}
	p, err := c.prove(t)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	fmt.Printf("%s: %d bytes paid, state %d verified in header %d (%s)\n", feed, r.Cap, p.StateHeight, p.Header.Height, time.Since(start).Round(time.Millisecond))
	return p, nil
}

func demo(output string, first, second window) error {
	if first.cost() < second.cost() {
		return errors.New("the relay must earn enough in the first window to fund the second")
	}
	opening := max(first.cost(), uint64(1_000_000))

	dir, err := os.MkdirTemp("", "ptvr-credits-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	starter, relay, alice, bob := generate(), generate(), generate(), generate()
	c, err := newCluster(dir, map[credit.ID]uint64{credit.Public(starter): opening})
	if err != nil {
		return err
	}
	defer c.close()
	for i := range c.replicas {
		if err = c.start(i); err != nil {
			return fmt.Errorf("start validator %d: %w", i, err)
		}
	}
	if err = waitFor("four validators", func() bool {
		for _, r := range c.replicas {
			if r.app.Snapshot().Height < 2 {
				return false
			}
		}
		return true
	}); err != nil {
		return err
	}
	fmt.Printf("Four loopback validators ready. One synthetic genesis allocation of %d bytes.\n", opening)
	if _, err = pay(c, starter, alice, relay, "Publisher A", first); err != nil {
		return err
	}
	if err = c.stop(3); err != nil {
		return err
	}
	fmt.Println("One validator offline. Relay is now the viewer.")
	proof, err := pay(c, relay, bob, bob, "Publisher B", second)
	if err != nil {
		return err
	}
	s := c.replicas[0].app.Snapshot()
	if s.Accounts[credit.Public(starter)].Available != opening-first.cost() || s.Accounts[credit.Public(relay)].Available != first.cost()-second.cost() ||
		s.Accounts[credit.Public(bob)].Available != second.cost() || len(s.Locks) != 0 || len(s.Paid) != 2 {
		return errors.New("unexpected balances")
	}
	fmt.Printf("Balances: original viewer %d, relay %d, publisher B %d.\n", opening-first.cost(), first.cost()-second.cost(), second.cost())
	if err = c.stop(2); err != nil {
		return err
	}
	time.Sleep(800 * time.Millisecond)
	stalled := c.replicas[0].app.Snapshot().Height
	// Submit a valid spend reservation during the outage. Mempool acceptance
	// must not be treated as evidence that the lock actually exists.
	pending := credit.Transaction{Body: credit.Body{Kind: credit.Reserve, Network: s.Network, Buyer: credit.Public(bob), Publisher: credit.Public(alice), Stream: first.Stream, Nonce: 1, Cap: 1, Until: stalled + 40}}
	pending.SignBuyer(bob)
	if err = c.broadcast(pending); err != nil {
		return err
	}
	time.Sleep(1500 * time.Millisecond)
	if frozen := c.replicas[0].app.Snapshot(); frozen.Height != stalled || len(frozen.Locks) != 0 {
		return errors.New("state grew without quorum")
	}
	fmt.Printf("Only two validators online. State held at height %d.\n", stalled)
	if err = c.start(2); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	if err = waitFor("quorum recovery", func() bool {
		for i := 0; i < 3; i++ {
			state := c.replicas[i].app.Snapshot()
			if state.Height <= stalled || len(state.Paid) != 2 || state.Locks[pending.ID()].Remaining != 1 {
				return false
			}
		}
		return true
	}); err != nil {
		return err
	}
	closeTx := credit.Transaction{Body: credit.Body{Kind: credit.Close, Network: s.Network, Buyer: credit.Public(bob), Reservation: pending.ID()}}
	closeTx.SignBuyer(bob)
	if err = c.submit(closeTx); err != nil {
		return err
	}
	fmt.Println("Third validator restarted from disk. Pending reservation finalized and refunded.")
	if output != "" {
		f, err := os.OpenFile(output, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = json.NewEncoder(f).Encode(proof)
		if closeErr := f.Close(); err != nil {
			return err
		} else if closeErr != nil {
			return closeErr
		}
		fmt.Printf("Offline verification: ptvr-ledger verify %q %s %s\n", output, s.Network, proof.Transaction.ID())
	}
	return nil
}

func verify(args []string) error {
	var network, tx credit.ID
	if err := network.UnmarshalText([]byte(args[1])); err != nil {
		return err
	}
	if err := tx.UnmarshalText([]byte(args[2])); err != nil {
		return err
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return err
	}
	if len(raw) > 65536 {
		return errors.New("oversized certificate")
	}
	var p certificate
	if err = json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if err = p.verify(network, tx); err != nil {
		return err
	}
	fmt.Printf("Verified payment %s at state height %d\n", tx, p.StateHeight)
	return nil
}

func run(args []string) error {
	if (len(args) == 1 || len(args) == 2) && args[0] == "demo" {
		output := ""
		if len(args) == 2 {
			output = args[1]
		}
		return demo(output, synthetic("Publisher A", 220000, 260000), synthetic("Publisher B", 90000, 110000))
	}
	if (len(args) == 3 || len(args) == 4) && args[0] == "replay" {
		a, err := readWindow(args[1])
		if err != nil {
			return err
		}
		b, err := readWindow(args[2])
		if err != nil {
			return err
		}
		if a.Pubkey == b.Pubkey {
			return errors.New("select different publishers")
		}
		output := ""
		if len(args) == 4 {
			output = args[3]
		}
		fmt.Println("Two Rust publisher signatures verified. Replaying manifest bytes using isolated test identities.")
		return demo(output, a, b)
	}
	if len(args) == 4 && args[0] == "verify" {
		return verify(args[1:])
	}
	return errors.New("usage: ptvr-ledger demo [NEW_PROOF_FILE] | replay FIRST SECOND [NEW_PROOF_FILE] | verify FILE TRUSTED_NETWORK EXPECTED_TX")
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
