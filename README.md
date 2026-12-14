# Pepper Tube VR credit ledger

Local consensus experiment for byte-denominated bandwidth credits. The streaming engine remains Rust. A separate Go application embeds CometBFT 0.38.27 and uses its in-process ABCI interface. The executable can run a disposable four-validator chain, replay the sizes and hashes in two signed Rust announcements and verify a saved payment certificate offline.

**Scope** — The four validators have separate keys, block databases and write-ahead logs. They run in one process on one computer with loopback peers. One operator controls the entire experiment. There are no remote validators, production balances, financial assets or public RPC ports. No program imports your desktop wallet. The player still uses the publisher-local test ledger to release media keys.

## Try the chain

From this repository, use Go 1.26 or newer.

~~~sh
go run ./cmd/ptvr-ledger demo
~~~

The demo creates fresh keys and starts four nodes. It funds one synthetic viewer with 1,000,000 test bytes. The viewer reserves and pays 480,000 bytes to a relay for publisher A. One validator goes offline. The relay then spends 200,000 bytes watching publisher B. The remaining balances are 520,000 for the first viewer, 280,000 for the relay, and 200,000 for B.

A second validator stops. The two remaining validators accept a reservation into the transaction pool but cannot finalize it. The demo checks the state remains unchanged, restarts the third validator using its existing disk state, waits for the reservation to commit, then closes and refunds it. All temporary node directories and signing keys are removed on normal exit.

Supply an unused filename to `ptvr-ledger demo` to keep a public proof. The command prints the network and transaction pins. The verifier requires both independently trusted values. A verifier that simply trusts identifiers supplied inside the proof would also accept an unrelated chain.

## Verify a recorded payment offline

From this repository, verify the included certificate against its network and transaction identifiers.

~~~sh
go run ./cmd/ptvr-ledger verify testdata/payment.json \
  53f413a53564baff05a49d552761309a957e4f160574ea77368d14acaa884700 \
  03b600bdd46ae7fe0e439a86d0ad100200cbf70729b7672e34a26d7ef755895b
~~~

The fixture contains public keys, the signed settlement, a state inclusion path and a CometBFT header and commit. It has no secret key or video data. The recorded payment appears in state 7, whose root was signed in header 8. The fixture proves a historical result in a fixed lab network. It cannot authorize live playback or demonstrate freshness.

## Build and test

Use Go 1.26 or newer. The workspace cache was populated using Go 1.26.12 for Apple silicon. On a new machine the first build fetches the modules in `go.mod` and verifies them with `go.sum`. From this repository run the following commands.

~~~sh
go mod verify
go vet ./...
go build -mod=readonly -trimpath -o bin/ptvr-ledger ./cmd/ptvr-ledger
go test -race ./...
PTVR_QUORUM_TEST=1 go test -race -count=1 -timeout 100s ./...
python3 -B tests/stream.py
~~~

The final two tests require loopback sockets. The Python integration test also requires a sibling [ptvr-node release build](https://github.com/LoFenk/ptvr-node) and FFmpeg. It starts two distinct publishers sequentially with temporary profiles. It fetches two complete fragments from each feed, verifies the observed payload sizes and local seller balances, and shuts down the media nodes before replaying the announcement data on a fresh chain.

You can replay two saved announcements manually. Export each with `ptvr --json stream manifest "$STREAM_ID"` on a receiver while the feed is live. Save each JSON response to its own file and run `ptvr-ledger replay first.json second.json`. Choose different publishers and a first window large enough to pay for the second.

The importer checks the Ed25519 signature over the exact Rust message, signing domain, derived stream ID, sequence order, fragment sizes and hashes. It selects the first complete odd/even pair from each manifest. Archived announcements are allowed in this offline experiment. Lab keys sign new payments using those sizes and ciphertext hashes. The original publisher and viewer have not signed a blockchain payment. The transaction contains no title, description, tag, nickname, IP address, video payload or playback key.

## Accounting and verification rules

| Operation | Rule |
| --- | --- |
| Genesis | The network ID commits to the chain ID, validator-set hash and opening balances. No normal transaction can mint credits. A fresh identity has zero bytes. The local lab funds its test buyer explicitly. |
| Reserve | A buyer signs its next nonce, publisher, stream, cap and last valid block. At most 128 MiB for up to 60 blocks. Available balance moves into escrow. |
| Settle | The buyer, publisher and each fragment seller sign the complete pair under separate role tags. The window number fixes the two sequence numbers. Each fragment is limited to 8 MiB. A buyer cannot pay itself. Sellers may be the same relay or the publisher. |
| Duplicate or conflicting spend | The window ID includes the network, buyer, publisher, stream and window number. A second settlement fails even under a newly opened reservation. The original proof remains available. |
| Close or expiry | A signed close returns the unused balance. Expiry refunds it at the start of the first block after the last valid height. Reservation expiry uses consensus height. |
| Consensus | The proposer filters conflicting transactions in order. Every replica independently rechecks a proposal before voting and rechecks the decided block. Available bytes plus reserved bytes must equal the opening supply. |
| Commit | The application atomically replaces the last committed snapshot after syncing the file, then syncs the parent directory. An uncommitted block is invisible to readers. |
| Proof | Ordered, typed Merkle leaves commit to network, height, supply, accounts, active reservations and paid windows. The verifier checks the expected settlement, trusted validator set, header height and hash, signed commit and payment inclusion. Three of four equal validators are required. |

Implementation references include the [CometBFT ABCI method specification](https://github.com/cometbft/cometbft/blob/v0.38.27/spec/abci/abci%2B%2B_methods.md) and [validator-set commit verification](https://github.com/cometbft/cometbft/blob/v0.38.27/types/validator_set.go).

## What remains before live settlement

- Bind transport identities to separate spending keys and scoped device permissions. Require live, fresh authorizations from actual senders, publisher and viewer. Existing trial grants must stay outside genesis.
- Implement witnessed initial issuance, explicit network enrollment, independent validators, trusted checkpoint distribution and recovery. Define fork, stale proof, expiry and key rotation policies.
- Add the publisher-side proof check before key release, including retrying the exact payment after a crash. A paid window can still be lost if a publisher disappears. Measure this before increasing the payment window.
- Replace whole-state copies, sorting, snapshot rewrites and unbounded history with a durable incremental authenticated store. This prototype is intended for small tests. Avoid a public validator endpoint until sizing and operational security reviews are complete.
- Signatures establish authorization. They cannot by themselves prove real-world delivery or rule out collusion. Payment participants and timing are observable, and a known public stream can be correlated with its on-chain ID.
