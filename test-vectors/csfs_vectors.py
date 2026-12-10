#!/usr/bin/env python3
"""Generate test vectors for OP_CHECKSIGFROMSTACK in leaf version 0xc2.

Usage: csfs_vectors.py PATH_TO_BIPS/bip-0340 > csfs.json

The BIP 340 reference code (reference.py) and its test vectors
(test-vectors.csv) are loaded from the given directory of the BIPs
repository.

The function csfs() below is an executable copy of the "Execution"
section of csfs-0xc2.mediawiki, restricted to the opcode itself: it
takes the stack and the remaining sigops budget before the opcode and
returns either None (the script fails) or the stack and the remaining
budget after it. Expected results in the vectors are written out
literally rather than computed with the same helpers.
"""

import csv
import importlib.util
import json
import os
import sys

DEFINED_FLAGS = {0x02}

# Tag of the stack context of flag 0x02 (schnorr-bip340.mediawiki).
STACK_TAG = "CHECKSIGMUX/stack"


def load_reference(bip340_dir):
    spec = importlib.util.spec_from_file_location(
        "bip340_reference", os.path.join(bip340_dir, "reference.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def schnorr_stack_cost(message):
    """Sigops cost of flag 0x02 in the stack context."""
    if len(message) <= 520:
        return 50
    return 50 + (len(message) - 520 + 127) // 128


def make_verify(ref):
    def verify_0x02(pubkey_data, message, signature):
        """Flag 0x02 verification procedure, stack context."""
        cost = schnorr_stack_cost(message)
        if len(pubkey_data) != 32 or len(signature) != 64:
            return False, cost
        digest = ref.tagged_hash(STACK_TAG, message)
        return ref.schnorr_verify(digest, pubkey_data, signature), cost
    return {0x02: verify_0x02}


def csfs(stack, budget, verify):
    """Return None if the script fails, else (stack, budget) after it."""
    if len(stack) < 3:
        return None
    signature, message, pubkey = stack[-3], stack[-2], stack[-1]
    rest = stack[:-3]
    if len(pubkey) == 0:
        return None
    if len(signature) == 0:
        return rest + [b""], budget
    flag, pubkey_data = pubkey[0], pubkey[1:]
    if flag not in DEFINED_FLAGS:
        return rest + [b"\x01"], budget
    ok, cost = verify[flag](pubkey_data, message, signature)
    budget -= cost
    if budget < 0:
        return None
    if not ok:
        return None
    return rest + [b"\x01"], budget


def main():
    bip340_dir = sys.argv[1]
    ref = load_reference(bip340_dir)
    verify = make_verify(ref)

    seckey = bytes.fromhex(
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF")
    aux = bytes(32)
    xonly = ref.pubkey_gen(seckey)
    key = b"\x02" + xonly

    def sign(message, key=seckey, aux=aux):
        """A flag 0x02 signature in the stack context."""
        return ref.schnorr_sign(ref.tagged_hash(STACK_TAG, message), key, aux)

    def sign_raw(message):
        """A plain BIP 340 signature over the message, as for BIP 348."""
        return ref.schnorr_sign(message, seckey, aux)

    def msg(n):
        return bytes((i * 7) & 0xff for i in range(n))

    cases = []

    def add(comment, stack, expected, budget=1000):
        """expected is "fail" or (element pushed, sigops cost charged)."""
        got = csfs(stack, budget, verify)
        case = {"comment": comment,
                "stack": [e.hex() for e in stack],
                "budget": budget}
        if expected == "fail":
            assert got is None, comment
            case["result"] = "fail"
        else:
            push, cost = expected
            want = (stack[:-3] + [push], budget - cost)
            assert got == want, (comment, got, want)
            case["result"] = "success"
            case["stackAfter"] = [e.hex() for e in got[0]]
            case["budgetAfter"] = got[1]
        cases.append(case)

    m32 = msg(32)
    s32 = sign(m32)

    # Stack shape and empty elements.
    add("fewer than three elements", [s32, m32], "fail")
    add("empty pubkey, empty signature", [b"", m32, b""], "fail")
    add("empty pubkey, non-empty signature", [s32, m32, b""], "fail")
    add("flag 0x02, empty signature", [b"", m32, key], (b"", 0))
    add("flag 0x02 with no pubkey_data, empty signature",
        [b"", m32, b"\x02"], (b"", 0))
    add("flag 0x02 with 31-byte pubkey_data, empty signature",
        [b"", m32, key[:-1]], (b"", 0))
    add("elements below the three operands are kept",
        [b"\xab", s32, m32, key], (b"\x01", 50))

    # Reserved flags (valid while these flags are reserved).
    add("reserved flag 0x01, garbage signature, not charged",
        [b"\x00" * 7, m32, b"\x01" + xonly], (b"\x01", 0))
    add("reserved flag 0xff with no pubkey_data, not charged",
        [b"\x01", b"", b"\xff"], (b"\x01", 0))
    add("reserved flag 0x01, 6000-byte message, not charged",
        [b"\x01", msg(6000), b"\x01" + xonly], (b"\x01", 0))

    # Flag 0x02: sizes.
    add("flag 0x02 with no pubkey_data, non-empty signature",
        [s32, m32, b"\x02"], "fail")
    add("flag 0x02 with 33-byte pubkey_data",
        [s32, m32, key + b"\x00"], "fail")
    add("flag 0x02, 65-byte signature (hash_type byte appended)",
        [s32 + b"\x01", m32, key], "fail")
    add("flag 0x02, 63-byte signature", [s32[:-1], m32, key], "fail")

    # Flag 0x02: validity.
    add("flag 0x02, valid signature over a 32-byte message",
        [s32, m32, key], (b"\x01", 50))
    bad = bytearray(s32)
    bad[63] ^= 1
    add("flag 0x02, invalid signature", [bytes(bad), m32, key], "fail")
    add("flag 0x02, valid signature, different message",
        [s32, msg(33)[1:], key], "fail")
    add("valid flag 0x02 signature and key, but under reserved flag 0x03",
        [s32, m32, b"\x03" + xonly], (b"\x01", 0))

    # Flag 0x02: domain separation. The stack context verifies BIP 340 over
    # the tagged hash of the message, never over the message itself.
    add("flag 0x02, plain BIP 340 signature over the raw message (valid "
        "under BIP 348)", [sign_raw(m32), m32, key], "fail")
    add("flag 0x02, signature valid for the tagged hash of a message, with "
        "that hash as the message",
        [s32, ref.tagged_hash(STACK_TAG, m32), key], "fail")

    # Flag 0x02: message length and cost.
    for n, cost in ((0, 50), (1, 50), (520, 50), (521, 51), (648, 51),
                    (649, 52), (1000, 54), (6000, 93)):
        m = msg(n)
        add("flag 0x02, valid signature over a %d-byte message" % n,
            [sign(m), m, key], (b"\x01", cost))

    # Sigops budget.
    add("flag 0x02, budget exactly enough",
        [s32, m32, key], (b"\x01", 50), budget=50)
    add("flag 0x02, budget one unit short",
        [s32, m32, key], "fail", budget=49)
    m6000 = msg(6000)
    s6000 = sign(m6000)
    add("flag 0x02, 6000-byte message, budget exactly enough",
        [s6000, m6000, key], (b"\x01", 93), budget=93)
    add("flag 0x02, 6000-byte message, budget one unit short",
        [s6000, m6000, key], "fail", budget=92)
    add("flag 0x02, empty signature, budget zero",
        [b"", m32, key], (b"", 0), budget=0)
    add("reserved flag 0x01, non-empty signature, budget zero",
        [b"\x01", m32, b"\x01" + xonly], (b"\x01", 0), budget=0)

    # BIP 340 test vectors, with the flag byte prepended to the key. Their
    # signatures are over the raw message, so the valid ones (valid under
    # BIP 348) fail here. Where the secret key is given, the vector is also
    # signed again over the tagged hash of its message, which is valid.
    with open(os.path.join(bip340_dir, "test-vectors.csv")) as f:
        for row in csv.DictReader(f):
            pubkey = bytes.fromhex(row["public key"])
            message = bytes.fromhex(row["message"])
            sig = bytes.fromhex(row["signature"])
            comment = "BIP 340 test vector %s" % row["index"]
            if row["comment"]:
                comment += " (%s)" % row["comment"]
            assert len(message) <= 520
            if row["verification result"] == "TRUE":
                add(comment + ": signature over the raw message, valid "
                    "under BIP 348", [sig, message, b"\x02" + pubkey], "fail")
            else:
                add(comment + ": invalid signature",
                    [sig, message, b"\x02" + pubkey], "fail")
            if row["secret key"]:
                resigned = sign(message, bytes.fromhex(row["secret key"]),
                                bytes.fromhex(row["aux_rand"]))
                add(comment + ": same key and message, signed over the "
                    "tagged hash", [resigned, message, b"\x02" + pubkey],
                    (b"\x01", 50))

    out = {
        "description": "OP_CHECKSIGFROMSTACK (0xcc) in leaf version 0xc2. "
                       "'stack' lists the stack before the opcode, bottom "
                       "first; the last three elements are signature, "
                       "message and pubkey. 'budget' is the remaining "
                       "sigops budget before the opcode. 'fail' means "
                       "script execution fails. 'success' gives the stack "
                       "and the remaining budget after the opcode. Defined "
                       "scheme flags: 0x02 (BIP 340 Schnorr, verified over "
                       "tagged_hash(\"CHECKSIGMUX/stack\", message)); all "
                       "other flags are reserved.",
        "definedFlags": sorted(DEFINED_FLAGS),
        "cases": cases,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
