#!/usr/bin/env python3
"""Independent check of test-vectors/event-v1.json using third-party libraries.

Needs: pip install cbor2 blake3 cryptography
Checks BLAKE3 ids, canonical CBOR (cbor2 canonical re-encoding), bech32m-free
fields, and the Ed25519 halves of every signature. ML-DSA is not checked here.
Usage: python3 tools/check_vectors.py test-vectors/event-v1.json
"""
import json
import sys

import blake3
import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MLDSA_SIG = 3309
MLDSA_PK = 1952


def b3(b):
    return blake3.blake3(b).digest()


def canon(obj):
    return cbor2.dumps(obj, canonical=True)


def body(items):
    return canon(items[:-1])


v = json.load(open(sys.argv[1]))
H = bytes.fromhex

# Inception: id = BLAKE3(8-item body); Ed25519 half of the self-signature.
inc = cbor2.loads(H(v["inception_wire_hex"]))
assert canon(inc) == H(v["inception_wire_hex"]), "inception not canonical"
assert len(inc) == 9 and inc[:5] == [1, 0, 0, 0, None]
ident = b3(body(inc))
assert ident.hex() == v["identity_id"], "identity id mismatch"
id_ed_pub = Ed25519PublicKey.from_public_bytes(inc[5][MLDSA_PK:])
id_ed_pub.verify(inc[8][MLDSA_SIG:], b"web4-keyevent-v1" + ident)
seed = H(v["identity_secret"])[32:]
assert Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw() == inc[5][MLDSA_PK:]
nxt = H(v["next_identity_secret"])  # next key commitment = BLAKE3(next public key)
assert len(inc[6]) == 32 and len(nxt) == 64

# Device certificate: [1, 100, identity, key_event_id, device_key, name, valid_from, valid_until, sig].
c = v["device_cert"]
cf = c["fields"]
cert_wire = H(c["expected_wire_hex"])
cert = cbor2.loads(cert_wire)
assert canon(cert) == cert_wire, "cert not canonical"
want = [cf["version"], cf["kind"], H(cf["identity"]), H(cf["key_event_id"]), H(cf["device_key"]),
        cf["name"], cf["valid_from"], cf["valid_until"]]
assert len(cert) == 9 and cert[:8] == want, "cert fields mismatch"
assert cert[2] == ident and cert[3] == ident, "M1: key_event_id is the inception id"
cert_id = b3(body(cert))
assert cert_id.hex() == c["expected_id"]
id_ed_pub.verify(cert[8][MLDSA_SIG:], b"web4-devcert-v1" + cert_id)
dev_pub = Ed25519PrivateKey.from_private_bytes(H(v["device_secret"])).public_key()
assert dev_pub.public_bytes_raw() == cert[4]
assert cf["valid_from"] < cf["valid_until"]

# Events.
prev = None
for i, e in enumerate(v["events"]):
    f = e["fields"]
    fields = [
        f["version"], H(f["author"]), H(f["device"]), f["seq"],
        None if f["prev"] is None else H(f["prev"]),
        f["created_at"], f["kind"], f["tags"], H(f["content_hex"]),
    ]
    b = canon(fields)
    assert b.hex() == e["expected_body_hex"], f"event {i}: body mismatch"
    eid = b3(b)
    assert eid.hex() == e["expected_id"], f"event {i}: id mismatch"
    wire = H(e["expected_wire_hex"])
    items = cbor2.loads(wire)
    assert canon(items) == wire and len(items) == 10 and items[:9] == fields
    dev_pub.verify(items[9], b"web4-event-v1" + eid)
    assert fields[2] == dev_pub.public_bytes_raw() and fields[1] == ident  # device = key
    assert cf["valid_from"] <= fields[5] < cf["valid_until"]  # created_at in window
    assert fields[4] == prev
    prev = eid

print(f"OK: inception, certificate and {len(v['events'])} events verified independently")
