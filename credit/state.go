package credit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/cometbft/cometbft/crypto/merkle"
)

type Account struct{ Available, Nonce uint64 }
type Lock struct {
	Buyer, Publisher, Stream ID
	Remaining                uint64
	Until                    int64
}
type State struct {
	Height   int64
	Network  ID
	Supply   uint64
	Accounts map[ID]Account
	Locks    map[ID]Lock
	Paid     map[ID]ID
}
type Genesis struct {
	Chain      string
	Validators ID
	Opening    map[ID]uint64
}

func (g Genesis) Initial() (*State, error) {
	if len(g.Chain) == 0 || len(g.Chain) > 50 || g.Validators == (ID{}) || len(g.Opening) == 0 {
		return nil, errors.New("invalid genesis")
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	s := &State{Network: Hash(append([]byte("ptvr/credits/genesis/v1\x00"), raw...)),
		Accounts: make(map[ID]Account), Locks: make(map[ID]Lock), Paid: make(map[ID]ID)}
	for who, n := range g.Opening {
		if who == (ID{}) || n == 0 || n > MaxSupply-s.Supply {
			return nil, errors.New("invalid opening balance")
		}
		s.Accounts[who] = Account{Available: n}
		s.Supply += n
	}
	return s, nil
}
func (s *State) clone() *State {
	c := *s
	c.Accounts = maps.Clone(s.Accounts)
	c.Locks = maps.Clone(s.Locks)
	c.Paid = maps.Clone(s.Paid)
	return &c
}
func (s *State) next() *State {
	n := s.clone()
	n.Height++
	for id, r := range n.Locks {
		if n.Height > r.Until {
			n.release(id, r)
		}
	}
	return n
}
func (s *State) release(id ID, r Lock) {
	a := s.Accounts[r.Buyer]
	a.Available += r.Remaining
	s.Accounts[r.Buyer] = a
	delete(s.Locks, id)
}
func (s *State) checkSupply() error {
	left := s.Supply
	for _, a := range s.Accounts {
		if a.Available > left {
			return errors.New("account surplus")
		}
		left -= a.Available
	}
	for _, r := range s.Locks {
		if r.Remaining == 0 || r.Remaining > left || r.Until < s.Height {
			return errors.New("invalid escrow")
		}
		left -= r.Remaining
	}
	if left != 0 {
		return errors.New("supply mismatch")
	}
	return nil
}

// apply validates the entire action before mutating any entries. All credit
// additions fit uint64 because genesis caps supply and each debit is matched.
func (s *State) apply(raw []byte) error {
	t, err := Decode(raw, s.Network)
	if err != nil {
		return err
	}
	if t.Kind == Reserve {
		a := s.Accounts[t.Buyer]
		if t.Nonce != a.Nonce+1 || t.Cap > a.Available || t.Until <= s.Height || t.Until-s.Height > MaxLifetime {
			return errors.New("unavailable funds, invalid nonce or deadline")
		}
		a.Available -= t.Cap
		a.Nonce = t.Nonce
		s.Accounts[t.Buyer] = a
		s.Locks[t.ID()] = Lock{t.Buyer, t.Publisher, t.Stream, t.Cap, t.Until}
		return nil
	}
	r, ok := s.Locks[t.Reservation]
	if !ok || r.Buyer != t.Buyer || r.Until < s.Height {
		return errors.New("no active reservation for buyer")
	}
	if t.Kind == Close {
		s.release(t.Reservation, r)
		return nil
	}
	if r.Publisher != t.Publisher || r.Stream != t.Stream {
		return errors.New("reservation does not cover this feed")
	}
	window := t.WindowID()
	if _, seen := s.Paid[window]; seen {
		return errors.New("window already paid")
	}
	cost := t.Parts[0].Bytes + t.Parts[1].Bytes
	if cost > r.Remaining {
		return errors.New("window exceeds reservation")
	}
	r.Remaining -= cost
	if r.Remaining == 0 {
		delete(s.Locks, t.Reservation)
	} else {
		s.Locks[t.Reservation] = r
	}
	for _, p := range t.Parts {
		a := s.Accounts[p.Seller]
		a.Available += p.Bytes
		s.Accounts[p.Seller] = a
	}
	s.Paid[window] = t.ID()
	return nil
}

func paidLeaf(window, tx ID) []byte {
	return encode(struct {
		Tag                 byte
		Window, Transaction ID
	}{3, window, tx})
}
func (s *State) leaves() [][]byte {
	items := make([][]byte, 0, 1+len(s.Accounts)+len(s.Locks)+len(s.Paid))
	items = append(items, encode(struct {
		Tag     byte
		Network ID
		Height  int64
		Supply  uint64
	}{0, s.Network, s.Height, s.Supply}))
	for id, a := range s.Accounts {
		items = append(items, encode(struct {
			Tag   byte
			Key   ID
			Value Account
		}{1, id, a}))
	}
	for id, r := range s.Locks {
		items = append(items, encode(struct {
			Tag   byte
			Key   ID
			Value Lock
		}{2, id, r}))
	}
	for id, tx := range s.Paid {
		items = append(items, paidLeaf(id, tx))
	}
	slices.SortFunc(items, bytes.Compare)
	return items
}
func (s *State) Root() []byte { return merkle.HashFromByteSlices(s.leaves()) }
func (s *State) PaymentProof(t Transaction) (*merkle.Proof, error) {
	if t.Kind != Settle || s.Paid[t.WindowID()] != t.ID() {
		return nil, errors.New("no such payment")
	}
	leaves := s.leaves()
	pos, ok := slices.BinarySearchFunc(leaves, paidLeaf(t.WindowID(), t.ID()), bytes.Compare)
	if !ok {
		return nil, fmt.Errorf("payment missing from tree")
	}
	_, proofs := merkle.ProofsFromByteSlices(leaves)
	return proofs[pos], nil
}
