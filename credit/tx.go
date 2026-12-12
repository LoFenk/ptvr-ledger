// Package credit implements a fixed-supply, byte-denominated ABCI application.
// It deliberately has no access to clocks, network services or media files.
package credit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

type ID [32]byte

func (id ID) String() string               { return hex.EncodeToString(id[:]) }
func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }
func (id *ID) UnmarshalText(b []byte) error {
	if len(b) != 64 {
		return errors.New("invalid identifier length")
	}
	_, err := hex.Decode(id[:], b)
	return err
}
func Public(key ed25519.PrivateKey) ID { return ID(key.Public().(ed25519.PublicKey)) }
func Hash(b []byte) ID                 { return sha256.Sum256(b) }
func encode(value any) []byte {
	var b bytes.Buffer
	if err := binary.Write(&b, binary.BigEndian, value); err != nil {
		panic(err)
	} // fixed-width program types only
	return b.Bytes()
}

type Kind byte

const (
	Reserve        Kind = 1
	Settle         Kind = 2
	Close          Kind = 3
	MaxFragment         = 8 << 20
	MaxReservation      = 128 << 20
	MaxLifetime         = 60 // measured in blocks
	MaxSupply           = 1 << 60
)

type Fragment struct {
	Sequence uint64
	Bytes    uint64
	Digest   ID
	Seller   ID
}

// All signers bind the complete pair, including its reservation and network.
// Network commits to the chain ID, pinned validator set and opening balances.
type Body struct {
	Kind        Kind
	Network     ID
	Buyer       ID
	Publisher   ID
	Stream      ID
	Nonce       uint64
	Cap         uint64
	Until       int64
	Reservation ID
	Window      uint64
	Parts       [2]Fragment
}
type Signature [ed25519.SignatureSize]byte
type Transaction struct {
	Body
	BuyerSig     Signature
	PublisherSig Signature
	SellerSig    [2]Signature
}

var txSize = binary.Size(Transaction{})

func (t Transaction) Bytes() []byte { return encode(t) }
func (b Body) ID() ID {
	return Hash(append([]byte("ptvr/credits/tx/v1\x00"), encode(b)...))
}
func (b Body) WindowID() ID {
	// Deduplicate the same window even when the buyer opens a new reservation.
	data := encode(struct {
		Network, Buyer, Publisher, Stream ID
		Window                            uint64
	}{b.Network, b.Buyer, b.Publisher, b.Stream, b.Window})
	return Hash(append([]byte("ptvr/credits/window/v1\x00"), data...))
}
func (b Body) message(role byte) []byte {
	id := b.ID()
	return append([]byte{role}, id[:]...)
}
func (t *Transaction) SignBuyer(k ed25519.PrivateKey) {
	t.BuyerSig = Signature(ed25519.Sign(k, t.message(1)))
}
func (t *Transaction) SignPublisher(k ed25519.PrivateKey) {
	t.PublisherSig = Signature(ed25519.Sign(k, t.message(2)))
}
func (t *Transaction) SignSeller(i int, k ed25519.PrivateKey) {
	t.SellerSig[i] = Signature(ed25519.Sign(k, t.message(byte(3+i))))
}

func Decode(raw []byte, network ID) (Transaction, error) {
	var t Transaction
	if len(raw) != txSize {
		return t, errors.New("invalid transaction size")
	}
	if err := binary.Read(bytes.NewReader(raw), binary.BigEndian, &t); err != nil {
		return t, err
	}
	if t.Network != network || t.Buyer == (ID{}) || !ed25519.Verify(t.Buyer[:], t.message(1), t.BuyerSig[:]) {
		return t, errors.New("wrong network or buyer authorization")
	}
	var zero ID
	switch t.Kind {
	case Reserve, Close:
		if t.PublisherSig != (Signature{}) || t.SellerSig != ([2]Signature{}) || t.Parts != ([2]Fragment{}) || t.Window != 0 {
			return t, errors.New("unexpected delivery data")
		}
		if t.Kind == Reserve {
			if t.Publisher == zero || t.Stream == zero || t.Cap == 0 || t.Cap > MaxReservation || t.Nonce == 0 || t.Reservation != zero {
				return t, errors.New("invalid reservation")
			}
		} else if t.Reservation == zero || t.Publisher != zero || t.Stream != zero || t.Nonce != 0 || t.Cap != 0 || t.Until != 0 {
			return t, errors.New("invalid close")
		}
	case Settle:
		if t.Nonce != 0 || t.Cap != 0 || t.Until != 0 || t.Window >= 1<<63-1 || t.Publisher == zero || t.Stream == zero || t.Reservation == zero {
			return t, errors.New("invalid settlement")
		}
		if !ed25519.Verify(t.Publisher[:], t.message(2), t.PublisherSig[:]) {
			return t, errors.New("bad publisher signature")
		}
		for i, p := range t.Parts {
			if p.Sequence != 2*t.Window+uint64(i)+1 || p.Bytes == 0 || p.Bytes > MaxFragment || p.Digest == zero ||
				p.Seller == t.Buyer || p.Seller == zero || !ed25519.Verify(p.Seller[:], t.message(byte(3+i)), t.SellerSig[i][:]) {
				return t, errors.New("invalid fragment or seller authorization")
			}
		}
	default:
		return t, errors.New("unknown transaction kind")
	}
	return t, nil
}
