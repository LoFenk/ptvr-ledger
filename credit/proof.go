package credit

import (
	"bytes"
	"errors"

	"github.com/cometbft/cometbft/crypto/merkle"
	"github.com/cometbft/cometbft/types"
)

// VerifyPayment uses the fixed lab validator set from trusted genesis.
// The caller must obtain chain, validators, expected transaction, payment
// height and network locally. A receipt or RPC acknowledgement is insufficient.
func VerifyPayment(g Genesis, validators *types.ValidatorSet, expected Transaction, height int64,
	header *types.Header, commit *types.Commit, proof *merkle.Proof) error {
	if validators == nil || header == nil || commit == nil || proof == nil || height < 1 {
		return errors.New("incomplete payment proof")
	}
	initial, err := g.Initial()
	if err != nil {
		return err
	}
	if _, err = Decode(expected.Bytes(), initial.Network); err != nil {
		return err
	}
	if expected.Kind != Settle || header.ChainID != g.Chain || header.Height != height+1 ||
		!bytes.Equal(validators.Hash(), g.Validators[:]) || !bytes.Equal(header.ValidatorsHash, g.Validators[:]) ||
		!bytes.Equal(header.NextValidatorsHash, g.Validators[:]) {
		return errors.New("untrusted header, height or validator set")
	}
	if err = header.ValidateBasic(); err != nil {
		return err
	}
	if err = commit.ValidateBasic(); err != nil {
		return err
	}
	if !bytes.Equal(header.Hash(), commit.BlockID.Hash) {
		return errors.New("commit is for a different block")
	}
	if err = validators.VerifyCommit(g.Chain, commit.BlockID, header.Height, commit); err != nil {
		return err
	}
	if err = proof.ValidateBasic(); err != nil {
		return err
	}
	if proof.Total < 1 || proof.Index < 0 || proof.Index >= proof.Total {
		return errors.New("invalid payment proof index")
	}
	return proof.Verify(header.AppHash, paidLeaf(expected.WindowID(), expected.ID()))
}
