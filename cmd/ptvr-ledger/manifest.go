package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"ptvr.local/ledger/credit"
)

type window struct {
	Stream credit.ID
	Pubkey credit.ID
	Number uint64
	Parts  [2]credit.Fragment
}

func (w window) cost() uint64 { return w.Parts[0].Bytes + w.Parts[1].Bytes }
func synthetic(name string, first, second uint64) window {
	w := window{Stream: credit.Hash([]byte(name))}
	for i, n := range []uint64{first, second} {
		w.Parts[i] = credit.Fragment{Sequence: uint64(i + 1), Bytes: n, Digest: credit.Hash(make([]byte, n+16))}
	}
	return w
}

// Read the exact signed bytes exported by the Rust node, without attempting
// to reproduce its JSON serializer. Archived announcements are permitted only
// in this offline replay lab. Live authorization also needs freshness checks.
func readWindow(path string) (window, error) {
	var w window
	f, err := os.Open(path)
	if err != nil {
		return w, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return w, err
	}
	if len(raw) > 65536 {
		return w, errors.New("manifest too large")
	}
	var card struct {
		ID                 credit.ID
		PublicKey          string `json:"public_key"`
		Message, Signature string
	}
	if err = json.Unmarshal(raw, &card); err != nil {
		return w, err
	}
	key, err := hex.DecodeString(card.PublicKey)
	if err != nil || len(key) != 36 || !bytes.Equal(key[:4], []byte{8, 1, 18, 32}) {
		return w, errors.New("expected libp2p Ed25519 key")
	}
	msg, err := hex.DecodeString(card.Message)
	if err != nil {
		return w, err
	}
	sig, err := hex.DecodeString(card.Signature)
	if err != nil || !ed25519.Verify(key[4:], msg, sig) {
		return w, errors.New("manifest signature rejected")
	}
	var fields []json.RawMessage
	if err = json.Unmarshal(msg, &fields); err != nil || len(fields) != 3 ||
		string(fields[0]) != "\"ptvr-lab-v1\"" || string(fields[1]) != "\"live\"" {
		return w, errors.New("unknown signed message domain")
	}
	var body struct {
		Session string
		Stopped bool
		Parts   []struct {
			Seq, Bytes uint64
			Digest     credit.ID
		}
	}
	if err = json.Unmarshal(fields[2], &body); err != nil {
		return w, err
	}
	if _, err = hex.DecodeString(body.Session); err != nil || len(body.Session) != 32 ||
		body.Stopped || len(body.Parts) < 2 || len(body.Parts) > 6 {
		return w, errors.New("invalid live manifest")
	}
	w.Stream = credit.Hash(append(key, []byte(body.Session)...))
	w.Pubkey = credit.ID(key[4:])
	if card.ID != w.Stream {
		return w, errors.New("incorrect stream identifier")
	}
	start := 0
	if body.Parts[0].Seq%2 == 0 {
		start = 1
	}
	if start+2 > len(body.Parts) {
		return w, errors.New("no complete pair")
	}
	for i, p := range body.Parts {
		if p.Bytes == 0 || p.Bytes > credit.MaxFragment || p.Seq == 0 || p.Seq >= 1<<63 ||
			p.Digest == (credit.ID{}) || (i > 0 && p.Seq != body.Parts[i-1].Seq+1) {
			return w, errors.New("invalid fragment history")
		}
	}
	w.Number = (body.Parts[start].Seq - 1) / 2
	for i := range w.Parts {
		p := body.Parts[start+i]
		w.Parts[i] = credit.Fragment{Sequence: p.Seq, Bytes: p.Bytes, Digest: p.Digest}
	}
	return w, nil
}
