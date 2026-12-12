package credit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"
)

type fixtures struct {
	buyer, publisher, left, right ed25519.PrivateKey
	g                             Genesis
	r, t                          Transaction
}

func key(i byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{i}, 32)) }
func setup(t *testing.T) fixtures {
	t.Helper()
	f := fixtures{buyer: key(1), publisher: key(2), left: key(3), right: key(4)}
	f.g = Genesis{"ptvr-unit", Hash([]byte("pinned")), map[ID]uint64{Public(f.buyer): 1000}}
	s, err := f.g.Initial()
	if err != nil {
		t.Fatal(err)
	}
	f.r = Transaction{Body: Body{Kind: Reserve, Network: s.Network, Buyer: Public(f.buyer), Publisher: Public(f.publisher), Stream: Hash([]byte("s")), Nonce: 1, Cap: 800, Until: 4}}
	f.r.SignBuyer(f.buyer)
	f.t = Transaction{Body: Body{Kind: Settle, Network: s.Network, Buyer: f.r.Buyer, Publisher: f.r.Publisher, Stream: f.r.Stream, Reservation: f.r.ID(),
		Parts: [2]Fragment{{1, 350, Hash([]byte("left")), Public(f.left)}, {2, 250, Hash([]byte("right")), Public(f.right)}}}}
	f.sign(&f.t)
	return f
}
func (f fixtures) sign(tx *Transaction) {
	tx.SignBuyer(f.buyer)
	tx.SignPublisher(f.publisher)
	tx.SignSeller(0, f.left)
	tx.SignSeller(1, f.right)
}
func mustApply(t *testing.T, s *State, tx Transaction) {
	t.Helper()
	if err := s.apply(tx.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := s.checkSupply(); err != nil {
		t.Fatal(err)
	}
}
func reject(t *testing.T, s *State, tx Transaction) {
	t.Helper()
	root := s.Root()
	if err := s.apply(tx.Bytes()); err == nil {
		t.Fatal("invalid transaction accepted")
	}
	if !bytes.Equal(root, s.Root()) {
		t.Fatal("rejection mutated state")
	}
}
func TestAtomicSignedSettlement(t *testing.T) {
	f := setup(t)
	s, _ := f.g.Initial()
	s = s.next()
	mustApply(t, s, f.r)
	reject(t, s, f.r)
	next := f.r
	next.Nonce++
	next.SignBuyer(f.buyer)
	reject(t, s, next)
	for _, edit := range []func(*Transaction){
		func(tx *Transaction) { tx.Parts[0].Bytes++ },
		func(tx *Transaction) { tx.SellerSig[1][14] ^= 1 },
		func(tx *Transaction) { tx.PublisherSig[3] ^= 1 },
		func(tx *Transaction) { tx.BuyerSig[1] ^= 1 },
		func(tx *Transaction) { tx.Network[0] ^= 1; f.sign(tx) },
		func(tx *Transaction) { tx.Parts[1].Sequence = 1; f.sign(tx) },
		func(tx *Transaction) { tx.Parts[1].Bytes = 451; f.sign(tx) },
		func(tx *Transaction) { tx.Parts[0].Bytes = 0; f.sign(tx) },
		func(tx *Transaction) { tx.Parts[0].Bytes = MaxFragment + 1; f.sign(tx) },
		func(tx *Transaction) { tx.Parts[1].Seller = tx.Buyer; f.sign(tx); tx.SignSeller(1, f.buyer) },
		func(tx *Transaction) { tx.Stream[0] ^= 1; f.sign(tx) },
	} {
		tx := f.t
		edit(&tx)
		reject(t, s, tx)
	}
	mustApply(t, s, f.t)
	reject(t, s, f.t)
	if s.Accounts[f.r.Buyer].Available != 200 || s.Accounts[Public(f.left)].Available != 350 ||
		s.Accounts[Public(f.right)].Available != 250 || s.Locks[f.r.ID()].Remaining != 200 {
		t.Fatal("wrong transfer")
	}
	closeTx := Transaction{Body: Body{Kind: Close, Network: s.Network, Buyer: f.r.Buyer, Reservation: f.r.ID()}}
	closeTx.SignBuyer(f.buyer)
	mustApply(t, s, closeTx)
	reject(t, s, closeTx)
	if s.Accounts[f.r.Buyer].Available != 400 {
		t.Fatal("refund mismatch")
	}
	next.Cap = 400
	next.SignBuyer(f.buyer)
	mustApply(t, s, next)
	replay := f.t
	replay.Reservation = next.ID()
	replay.Parts[0].Bytes = 10
	f.sign(&replay)
	reject(t, s, replay)
}
func TestExpiryAndMerkle(t *testing.T) {
	f := setup(t)
	s, _ := f.g.Initial()
	s = s.next()
	mustApply(t, s, f.r)
	for s.Height < 4 {
		s = s.next()
	}
	expired := s.next()
	if expired.Accounts[f.r.Buyer].Available != 1000 || len(expired.Locks) != 0 {
		t.Fatal("expired reservation")
	}
	reject(t, expired, f.t)
	reject(t, expired, f.r)
	mustApply(t, s, f.t)
	p, err := s.PaymentProof(f.t)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Verify(s.Root(), paidLeaf(f.t.WindowID(), f.t.ID())); err != nil {
		t.Fatal(err)
	}
	if p.Verify(s.Root(), paidLeaf(f.t.WindowID(), f.r.ID())) == nil {
		t.Fatal("wrong payment verified")
	}
	if !bytes.Equal(s.Root(), s.clone().Root()) {
		t.Fatal("inconsistent root")
	}
}
func TestABCICommitBoundary(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	dir := t.TempDir()
	app, err := Open(dir, f.g)
	if err != nil {
		t.Fatal(err)
	}
	txs := [][]byte{f.r.Bytes(), f.r.Bytes(), f.t.Bytes()}
	p, err := app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Height: 1, MaxTxBytes: 1 << 20, Txs: txs})
	if err != nil || len(p.Txs) != 2 {
		t.Fatal("proposal should filter conflict", err)
	}
	resp, _ := app.ProcessProposal(ctx, &abci.RequestProcessProposal{Height: 1, Txs: txs})
	if resp.Status != abci.ResponseProcessProposal_REJECT {
		t.Fatal("bad proposal")
	}
	if _, err = app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Height: 1, Txs: txs}); err == nil {
		t.Fatal("invalid block")
	}
	result, err := app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Height: 1, Txs: p.Txs})
	if err != nil {
		t.Fatal(err)
	}
	before, err := Open(dir, f.g)
	if err != nil || before.Snapshot().Height != 0 || app.Snapshot().Height != 0 {
		t.Fatal("uncommitted block visible")
	}
	if _, err = app.Commit(ctx, &abci.RequestCommit{}); err != nil {
		t.Fatal(err)
	}
	after, err := Open(dir, f.g)
	if err != nil || after.Snapshot().Height != 1 || !bytes.Equal(after.Snapshot().Root(), result.AppHash) {
		t.Fatal("restart mismatch", err)
	}
	reject(t, after.Snapshot(), f.t)
	f.g.Chain += "x"
	if _, err = Open(dir, f.g); err == nil {
		t.Fatal("wrong network")
	}
	f.g.Chain = "ptvr-unit"
	raw, _ := json.Marshal(snapshot{after.Snapshot(), []byte{0}})
	if err = os.WriteFile(filepath.Join(dir, "credits.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, f.g); err == nil {
		t.Fatal("corrupt checkpoint")
	}
}
func FuzzDecode(f *testing.F) {
	f.Add(make([]byte, txSize))
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = Decode(raw, ID{}) })
}
