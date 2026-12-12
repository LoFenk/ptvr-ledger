package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"ptvr.local/ledger/credit"
)

// These two pins were captured independently of the public certificate from
// a successful four-validator lab run. This test needs no network or keys.
func TestArchivedPayment(t *testing.T) {
	const network = "53f413a53564baff05a49d552761309a957e4f160574ea77368d14acaa884700"
	const tx = "03b600bdd46ae7fe0e439a86d0ad100200cbf70729b7672e34a26d7ef755895b"
	if err := verify([]string{"../../testdata/payment.json", network, tx}); err != nil {
		t.Fatal(err)
	}
}

func TestLocalQuorum(t *testing.T) {
	if os.Getenv("PTVR_QUORUM_TEST") != "1" {
		t.Skip("set PTVR_QUORUM_TEST=1 for the four-node loopback test")
	}
	path := filepath.Join(t.TempDir(), "proof.json")
	if err := run([]string{"demo", path}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p certificate
	if err = json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	network, tx := p.Transaction.Network, p.Transaction.ID()
	if err = p.verify(network, tx); err != nil {
		t.Fatal(err)
	}
	if p.verify(credit.ID{}, tx) == nil || p.verify(network, credit.ID{}) == nil {
		t.Fatal("incorrect trust accepted")
	}
	p.StateHeight++
	if p.verify(network, tx) == nil {
		t.Fatal("incorrect height")
	}
	p.StateHeight--
	p.Commit.Signatures = p.Commit.Signatures[:2]
	if p.verify(network, tx) == nil {
		t.Fatal("insufficient commit")
	}
}
