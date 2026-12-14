"""Replay actual signed Rust manifests through a disposable chain.

The Rust test nodes keep using their local test ledger for key release.
The independent Go validator lab uses throwaway signing keys for settlement.
"""
import copy
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE.parent / "ptvr-node/tests"))
from swarm import disposable, get, metered as launch, run, shutdown, wait

LEDGER = HERE / "bin/ptvr-ledger"


def lab(*args, expect=True):
    p = subprocess.run([str(LEDGER), *map(str, args)], text=True, capture_output=True, timeout=100)
    if expect:
        assert p.returncode == 0, (p.stdout, p.stderr)
        print(p.stdout, end="")
    else:
        assert p.returncode == 1, (p.stdout, p.stderr)
    return p.stdout


def deliver(root, label, rate, indirect):
    origin, viewer = root / ("pub-" + label), root / ("view-" + label)
    address = launch(origin, "--test-credit", "50MB")
    seller = origin
    if indirect:
        seller = root / "relay"
        address = launch(seller, "--relay", "--peer", address)
    launch(viewer, "--peer", address)
    stream = run(origin, "stream", "start", "--test-pattern", "--width", "960",
                 "--mbps", str(rate), "--title", "Test " + label, "--confirm-live")["id"]
    wait(lambda: any(s["id"] == stream and s["segments"] >= 3
                     for s in run(viewer, "stream", "list")["streams"]))
    manifest = run(viewer, "stream", "manifest", stream)
    _, _, body = json.loads(bytes.fromhex(manifest["message"]))
    path = root / (label + ".json")
    path.write_text(json.dumps(manifest))
    start = 0 if body["parts"][0]["seq"] % 2 else 1
    parts = body["parts"][start:start + 2]
    assert len(parts) == 2
    playlist = run(viewer, "watch", stream, "--max-spend", "20MB",
                   "--player", "url", "--yes")["playlist"]
    total = 0
    for part in parts:
        clear = get(playlist.rsplit("/", 1)[0] + "/" + str(part["seq"]) + ".m4s")
        assert len(clear) == part["bytes"]
        total += len(clear)
    # A direct seller owns this ledger. Only the independent relay needs a peer query.
    query = ["--publisher", manifest["publisher"]] if indirect else []
    assert run(seller, "wallet", "balance", *query)["test_bytes"] == 50_000_000 + total
    run(viewer, "close")
    run(origin, "stream", "stop")
    shutdown(viewer)
    if indirect:
        shutdown(seller)
    shutdown(origin)
    return path, total


def check(root):
    first, earned = deliver(root, "A", 3, True)
    second, spent = deliver(root, "B", 1, False)
    assert earned >= spent > 0
    bad = root / "tampered.json"
    card = json.loads(first.read_text())
    sig = bytearray.fromhex(card["signature"])
    sig[0] ^= 1
    card["signature"] = sig.hex()
    bad.write_text(json.dumps(card))
    lab("replay", bad, second, expect=False)
    lab("replay", first, first, expect=False)
    proof = root / "certificate.json"
    report = lab("replay", first, second, proof)
    assert f"Publisher A: {earned} bytes paid" in report
    assert f"Publisher B: {spent} bytes paid" in report
    assert f"relay {earned-spent}," in report
    network, tx = report.split()[-2:]
    lab("verify", proof, network, tx)
    lab("verify", proof, "00"*32, tx, expect=False)
    lab("verify", proof, network, "00"*32, expect=False)
    data = json.loads(proof.read_text())
    for field, key in [("Header", "height"), ("Proof", "index"), ("Commit", "signatures")]:
        altered = copy.deepcopy(data)
        if field == "Header":
            altered[field][key] += 1
        elif field == "Proof":
            altered[field][key] = -1
        else:
            altered[field][key] = []
        bad.write_text(json.dumps(altered))
        lab("verify", bad, network, tx, expect=False)
    print("PASS real media sizes, independent publisher verification, conserved credits, quorum restart and offline proof checks")


if __name__ == "__main__":
    disposable(check)
