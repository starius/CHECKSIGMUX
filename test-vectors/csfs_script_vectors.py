#!/usr/bin/env python3
"""Generate script-level test vectors for leaf version 0xc2 with
OP_CHECKSIGFROMSTACK.

Usage: csfs_script_vectors.py > csfs-scripts.json

Each vector is the script path spend of one input with a leaf version 0xc2
script, validated by the reference implementation in ../reference. The
spent output of that input is a P2TR output committing to the leaf, so the
control block is valid, although the reference implementation does not
check it. The generator asserts the result of every vector and, for
failures, the reason, so that each vector fails for the reason its comment
gives. For the sigops budget vectors it also computes the budget from the
witness independently of the reference implementation.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "reference"))

import bip340  # noqa: E402
from checksigmux import (Interpreter, ScriptError, Tx,  # noqa: E402
                         LEAF_VERSION, SCHNORR_STACK_TAG, tapleaf_hash)

OP_0, OP_1, OP_2, OP_3 = 0x00, 0x51, 0x52, 0x53
OP_IF, OP_ENDIF, OP_DROP, OP_2DROP, OP_3DUP = 0x63, 0x68, 0x75, 0x6d, 0x6f
OP_VERIF, OP_EQUAL, OP_DUP = 0x65, 0x87, 0x76
OP_TOALTSTACK, OP_FROMALTSTACK = 0x6b, 0x6c
OP_ADD, OP_NUMEQUAL = 0x93, 0x9c
OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY = 0xab, 0xac, 0xad
OP_CHECKSIGADD, OP_CSFS, OP_SUCCESS187, OP_PUSHDATA1 = 0xba, 0xcc, 0xbb, 0x4c


def seckey(i):
    return i.to_bytes(32, "big")


SK_A, SK_B, SK_INTERNAL = seckey(0xA11CE), seckey(0xB0B), seckey(0x1D)
XONLY_A, XONLY_B = bip340.pubkey_gen(SK_A), bip340.pubkey_gen(SK_B)
KEY_A, KEY_B = b"\x02" + XONLY_A, b"\x02" + XONLY_B
KEY_RESERVED = b"\x01" + XONLY_B
AUX = bytes(32)


def push(data):
    if len(data) < 0x4c:
        return bytes([len(data)]) + data
    if len(data) <= 0xff:
        return bytes([OP_PUSHDATA1, len(data)]) + data
    return b"\x4d" + len(data).to_bytes(2, "little") + data


def script(*parts):
    return b"".join(bytes([p]) if isinstance(p, int) else push(p)
                    for p in parts)


def p2tr(leaf_script, sibling=None):
    """scriptPubKey and control block for a script tree with this leaf and,
    if sibling is given, a second leaf with that script."""
    internal = bip340.pubkey_gen(SK_INTERNAL)
    root = tapleaf_hash(leaf_script)
    path = b""
    if sibling is not None:
        path = tapleaf_hash(sibling)
        root = bip340.tagged_hash("TapBranch", b"".join(sorted([root, path])))
    tweak = bip340.tagged_hash("TapTweak", internal + root)
    Q = bip340.point_add(bip340.lift_x(bip340.int_from_bytes(internal)),
                         bip340.point_mul(bip340.G,
                                          bip340.int_from_bytes(tweak)))
    control = bytes([LEAF_VERSION | (bip340.y(Q) & 1)]) + internal + path
    return b"\x51\x20" + bip340.bytes_from_point(Q), control


OTHER_SPK = b"\x51\x20" + bytes(range(32))
TX = Tx(version=2,
        inputs=[(bip340.hash_sha256(b"prevout 0") + (0).to_bytes(4, "little"),
                 0xfffffffd),
                (bip340.hash_sha256(b"prevout 1") + (1).to_bytes(4, "little"),
                 0xfffffffd)],
        outputs=[(90000, OTHER_SPK)],
        locktime=0)


def spent_outputs(leaf_script, index, sibling=None):
    spk, _ = p2tr(leaf_script, sibling)
    return [(50000, spk if i == index else OTHER_SPK) for i in range(2)]


def interpreter(leaf_script, index, csfs_active, sibling=None):
    return Interpreter(TX, spent_outputs(leaf_script, index, sibling), index,
                       csfs_active=csfs_active)


def tx_message(leaf_script, hash_type, index=0, codesep_pos=None,
               annex=None, sibling=None):
    """The signature message of a flag 0x02 transaction signature."""
    it = interpreter(leaf_script, index, True, sibling)
    it.script, it.annex = leaf_script, annex
    if codesep_pos is not None:
        it.codesep_pos = codesep_pos
    return it.message(hash_type, 0x02)


def tx_sign(leaf_script, hash_type, sk=SK_A, index=0, codesep_pos=None,
            annex=None, sibling=None, aux=AUX):
    """A flag 0x02 transaction signature, with the hash_type byte unless
    hash_type is 0x00 (SIGHASH_DEFAULT), which is signed without it."""
    message = tx_message(leaf_script, hash_type, index, codesep_pos, annex,
                         sibling)
    sig = bip340.schnorr_sign(message, sk, aux)
    return sig if hash_type == 0x00 else sig + bytes([hash_type])


def stack_sign(message, sk=SK_A, aux=AUX):
    """A flag 0x02 signature in the stack context: BIP 340 over the tagged
    hash of the message."""
    return bip340.schnorr_sign(bip340.tagged_hash(SCHNORR_STACK_TAG, message),
                               sk, aux)


def default_sig_ending(leaf_script, want):
    """A 64-byte SIGHASH_DEFAULT signature whose last byte satisfies want."""
    for i in range(1 << 16):
        sig = tx_sign(leaf_script, 0x00, aux=i.to_bytes(32, "big"))
        if want(sig[-1]):
            return sig
    raise RuntimeError("no signature found")


def witness_size(witness):
    """Serialized size of a witness, computed here independently of the
    reference implementation."""
    def compact_size_len(n):
        return 1 if n < 0xfd else 3 if n <= 0xffff else 5
    return compact_size_len(len(witness)) + sum(
        compact_size_len(len(w)) + len(w) for w in witness)


def msg(n):
    return bytes((i * 7) & 0xff for i in range(n))


M = msg(32)
SIG_A = stack_sign(M, SK_A)
SIG_B = stack_sign(M, SK_B)
BAD_SIG_A = SIG_A[:63] + bytes([SIG_A[63] ^ 1])

cases = []


def add(comment, leaf_script, stack, expected, error=None, index=0,
        csfs_active=True, annex=None, sibling=None, control=None,
        budget_after=None):
    """Add a vector. A failing vector must name the reason it fails with.
    budget_after, if given, is the sigops budget expected to remain after a
    successful execution."""
    assert (expected == "fail") == (error is not None), comment
    if control is None:
        _, control = p2tr(leaf_script, sibling)
    witness = list(stack) + [leaf_script, control]
    if annex is not None:
        witness.append(annex)
    it = interpreter(leaf_script, index, csfs_active, sibling)
    try:
        it.run(witness)
        got, reason = "success", None
    except ScriptError as e:
        got, reason = "fail", str(e)
    assert got == expected, (comment, got, reason)
    assert reason == error, (comment, reason, error)
    if budget_after is not None:
        assert it.budget == budget_after, (comment, it.budget)
    cases.append({
        "comment": comment,
        "tx": TX.serialize().hex(),
        "spentOutputs": [{"amount": a, "scriptPubKey": s.hex()}
                         for a, s in spent_outputs(leaf_script, index,
                                                   sibling)],
        "inputIndex": index,
        "witness": [w.hex() for w in witness],
        "csfsActive": csfs_active,
        "result": expected,
    })


def main():
    # Activation and decoding of OP_CHECKSIGFROMSTACK.
    s = script(KEY_A, OP_CSFS)
    add("CSFS, valid signature", s, [SIG_A, M], "success")
    add("CSFS not active: 0xcc is OP_SUCCESS204", s, [SIG_A, M], "success",
        csfs_active=False)
    add("CSFS, invalid signature", s, [BAD_SIG_A, M], "fail",
        error="invalid signature")
    add("CSFS not active, invalid signature: OP_SUCCESS204 succeeds", s,
        [BAD_SIG_A, M], "success", csfs_active=False)

    s = script(OP_0, OP_IF, KEY_A, OP_CSFS, OP_ENDIF, OP_2DROP, OP_1)
    add("CSFS with an invalid signature in an unexecuted branch is not "
        "executed", s, [BAD_SIG_A, M], "success")
    s = script(OP_1, OP_IF, KEY_A, OP_CSFS, OP_ENDIF, OP_DROP, OP_1)
    add("CSFS with an invalid signature in an executed branch", s,
        [BAD_SIG_A, M], "fail", error="invalid signature")

    s = script(b"\xcc", OP_DROP, OP_0)
    add("0xcc as pushed data is not an opcode (active)", s, [], "fail",
        error="script evaluated to false")
    add("0xcc as pushed data is not an opcode (not active)", s, [], "fail",
        error="script evaluated to false", csfs_active=False)

    s = script(KEY_A, OP_CSFS, OP_SUCCESS187)
    add("another OP_SUCCESSx in the script still makes it succeed, even "
        "with an invalid CSFS signature", s, [BAD_SIG_A, M], "success")

    s = script(KEY_A, OP_CSFS) + bytes([OP_PUSHDATA1])
    add("malformed push after 0xcc, not active: OP_SUCCESS204 comes first",
        s, [SIG_A, M], "success", csfs_active=False)
    add("malformed push after 0xcc, active: the script fails to decode", s,
        [SIG_A, M], "fail", error="bad opcode")

    # CSFS operands.
    s = script(KEY_RESERVED, OP_CSFS)
    add("CSFS, reserved flag 0x01, garbage signature", s,
        [b"\x00" * 7, M], "success")
    add("CSFS, reserved flag 0x01, 6000-byte message", s,
        [b"\x01", msg(6000)], "success")
    s = script(KEY_A, OP_CSFS)
    big = msg(6000)
    add("CSFS, flag 0x02, valid signature over a 6000-byte message", s,
        [stack_sign(big), big], "success")
    add("6001-byte element on the initial stack", s,
        [stack_sign(msg(6001)), msg(6001)], "fail",
        error="initial stack element too large")
    s = script(KEY_A, OP_CSFS, OP_0, OP_NUMEQUAL)
    add("CSFS, empty signature pushes the empty vector", s, [b"", M],
        "success")
    s = script(b"", OP_CSFS)
    add("CSFS, empty public key fails even with an empty signature", s,
        [b"", M], "fail", error="empty public key")
    s = script(KEY_A, OP_CSFS)
    add("CSFS, 65-byte signature (hash_type byte appended)", s,
        [SIG_A + b"\x01", M], "fail", error="invalid signature")

    # Domain separation: no signature is valid in both the stack and the
    # transaction context.
    s = script(KEY_A, OP_CSFS)
    raw = bip340.schnorr_sign(M, SK_A, AUX)
    add("CSFS, plain BIP 340 signature over the raw message (valid under "
        "BIP 348)", s, [raw, M], "fail", error="invalid signature")
    sighash = tx_message(s, 0x01)
    txsig = tx_sign(s, 0x01)
    assert bip340.schnorr_verify(sighash, XONLY_A, txsig[:64])
    add("CSFS, transaction signature for this input without its hash_type "
        "byte, with its signature message as the message", s,
        [txsig[:64], sighash], "fail", error="invalid signature")
    s = script(KEY_A, OP_CHECKSIG)
    sighash = tx_message(s, 0x01)
    add("CHECKSIG, stack signature over the signature message of this "
        "input, with a hash_type byte appended", s,
        [stack_sign(sighash) + b"\x01"], "fail", error="invalid signature")
    s = script(KEY_A, OP_CHECKSIGVERIFY, KEY_A, OP_CSFS)
    sighash = tx_message(s, 0x01)
    txsig = tx_sign(s, 0x01)
    add("the same signature checked by CHECKSIGVERIFY and, without its "
        "hash_type byte, by CSFS over the signature message", s,
        [txsig[:64], sighash, txsig], "fail", error="invalid signature")
    add("CHECKSIGVERIFY and CSFS over the signature message, with a "
        "separate stack signature", s,
        [stack_sign(sighash), sighash, txsig], "success")

    # Transaction signatures in leaf version 0xc2.
    s = script(KEY_A, OP_CHECKSIG)
    for h in (0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        add("CHECKSIG, flag 0x02, hash_type 0x%02x" % h, s,
            [tx_sign(s, h)], "success")
    valid = {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}
    add("CHECKSIG, valid 64-byte SIGHASH_DEFAULT signature: rejected, "
        "its last byte is not a valid hash_type", s,
        [default_sig_ending(s, lambda b: b not in valid | {0x00})], "fail",
        error="invalid hash_type")
    add("CHECKSIG, valid 64-byte SIGHASH_DEFAULT signature ending in 0x01: "
        "rejected, the remaining 63 bytes are not a signature", s,
        [default_sig_ending(s, lambda b: b == 0x01)], "fail",
        error="invalid signature")
    add("CHECKSIG, valid SIGHASH_DEFAULT signature with explicit hash_type "
        "0x00", s, [tx_sign(s, 0x00) + b"\x00"], "fail",
        error="invalid hash_type")
    add("CHECKSIG, SIGHASH_SINGLE without a corresponding output", s,
        [tx_sign(s, 0x01)[:64] + b"\x03"], "fail", index=1,
        error="SIGHASH_SINGLE without a corresponding output")
    add("CHECKSIG, signature with key_version 0x02 for another input", s,
        [tx_sign(s, 0x01, index=1)], "fail", error="invalid signature")
    s = script(KEY_RESERVED, OP_CHECKSIG)
    add("CHECKSIG, reserved flag 0x01, garbage signature", s,
        [b"\x00" * 7], "success")

    s = script(OP_CODESEPARATOR, KEY_A, OP_CHECKSIG)
    add("CHECKSIG after OP_CODESEPARATOR at position 0", s,
        [tx_sign(s, 0x01, codesep_pos=0)], "success")
    add("CHECKSIG after OP_CODESEPARATOR, signature without it", s,
        [tx_sign(s, 0x01)], "fail", error="invalid signature")
    s = script(KEY_A, OP_DROP, OP_CODESEPARATOR, OP_0, OP_IF,
               OP_CODESEPARATOR, OP_ENDIF, KEY_A, OP_CHECKSIG)
    add("CHECKSIG, last executed OP_CODESEPARATOR at position 2 (a "
        "multi-byte push counts as one opcode; the one at 5 is not "
        "executed)", s, [tx_sign(s, 0x01, codesep_pos=2)], "success")
    add("CHECKSIG, signature for the unexecuted OP_CODESEPARATOR at "
        "position 5", s, [tx_sign(s, 0x01, codesep_pos=5)], "fail",
        error="invalid signature")
    s = script(OP_0, OP_IF, OP_1, OP_DROP, OP_ENDIF, OP_CODESEPARATOR,
               KEY_A, OP_CHECKSIG)
    add("CHECKSIG after OP_CODESEPARATOR at position 5: the unexecuted "
        "opcodes before it are counted", s,
        [tx_sign(s, 0x01, codesep_pos=5)], "success")
    add("CHECKSIG after OP_CODESEPARATOR at position 5, signature for "
        "position 3 (only executed opcodes counted)", s,
        [tx_sign(s, 0x01, codesep_pos=3)], "fail", error="invalid signature")

    s = script(KEY_A, OP_CHECKSIG)
    annex = b"\x50\x01\x02"
    add("CHECKSIG with an annex", s, [tx_sign(s, 0x01, annex=annex)],
        "success", annex=annex)
    add("CHECKSIG with an annex, signature without it", s,
        [tx_sign(s, 0x01)], "fail", annex=annex, error="invalid signature")

    # OP_CHECKSIGADD.
    s = script(OP_0, KEY_A, OP_CHECKSIGADD)
    add("CHECKSIGADD, flag 0x02, valid signature: 0 + 1", s,
        [tx_sign(s, 0x01)], "success")
    s = script(OP_0, KEY_A, OP_CHECKSIGADD, OP_0, OP_NUMEQUAL)
    add("CHECKSIGADD, flag 0x02, empty signature: n unchanged", s, [b""],
        "success")
    s = script(OP_0, KEY_A, OP_CHECKSIGADD)
    add("CHECKSIGADD, flag 0x02, invalid signature", s,
        [tx_sign(s, 0x01, sk=SK_B)], "fail", error="invalid signature")
    s = script(KEY_RESERVED, OP_CHECKSIGADD, b"\x00\x00\x00\x80\x00",
               OP_EQUAL)
    add("CHECKSIGADD, n = 0x7fffffff: the result 2^31 is pushed as five "
        "bytes", s, [b"\x00" * 7, b"\xff\xff\xff\x7f"], "success")
    add("CHECKSIGADD, five-byte n", s,
        [b"\x00" * 7, b"\x00\x00\x00\x00\x00"], "fail",
        error="number too large")
    s = script(KEY_RESERVED, OP_CHECKSIGADD, OP_1, OP_EQUAL)
    add("CHECKSIGADD, n is negative zero (0x80), a valid encoding of 0", s,
        [b"\x00" * 7, b"\x80"], "success")

    # Limits and rules inherited from BIP 342.
    s = script(OP_IF, OP_1, OP_ENDIF)
    add("MINIMALIF: OP_IF argument 0x02", s, [b"\x02"], "fail",
        error="MINIMALIF")
    s = script(OP_0, OP_IF, OP_VERIF, OP_ENDIF, OP_1)
    add("OP_VERIF fails even in an unexecuted branch", s, [], "fail",
        error="bad opcode")
    s = script(OP_0, OP_IF, msg(6001), OP_ENDIF, OP_1)
    add("a 6001-byte push fails even in an unexecuted branch", s, [],
        "fail", error="push too large")
    s = script(OP_0, OP_IF, msg(6000), OP_ENDIF, OP_1)
    add("a 6000-byte push in an unexecuted branch", s, [], "success")
    s = script(OP_SUCCESS187)
    add("OP_SUCCESSx skips the initial stack limits", s,
        [msg(6001)] + [b""] * 1000, "success")
    s = script(OP_DROP, OP_1)
    add("initial stack of 1001 elements", s, [b""] * 1001, "fail",
        error="stack size")
    s = script(*([OP_TOALTSTACK] * 500), OP_DUP)
    add("1001 elements on the stack and altstack together", s,
        [b"\x01"] * 1000, "fail", error="stack size")
    s = script(OP_1)
    add("two elements left on the stack", s, [b"\x01"], "fail",
        error="stack must have exactly one element")
    s = script(KEY_A, OP_CHECKSIG)
    add("control block with a 129-node path", s, [tx_sign(s, 0x01)],
        "fail", control=p2tr(s)[1] + bytes(32 * 129),
        error="control block is not for leaf version 0xc2")

    # CSFS together with the other signature opcodes.
    s = script(KEY_A, OP_CHECKSIG, KEY_RESERVED, OP_CHECKSIGADD,
               OP_TOALTSTACK, KEY_B, OP_CSFS, OP_FROMALTSTACK, OP_ADD, OP_3,
               OP_NUMEQUAL)
    add("CHECKSIG, CHECKSIGADD with a reserved flag and CSFS counted "
        "together: 3 of 3", s,
        [SIG_B, M, b"\x00" * 7, tx_sign(s, 0x01)], "success")
    add("CHECKSIG, CHECKSIGADD with a reserved flag and CSFS counted "
        "together: empty CSFS signature, 2 of 3", s,
        [b"", M, b"\x00" * 7, tx_sign(s, 0x01)], "fail",
        error="script evaluated to false")

    # The sigops budget is shared by CHECKSIG and CSFS. The padding
    # element is chosen so that the budget, 50 plus the serialized witness
    # including the script, the control block (with one path node) and the
    # annex, equals the cost exactly; one byte less fails.
    sibling = script(OP_1)
    annex = b"\x50\x00"
    n = 7

    def budget_script(n):
        return script(KEY_A, OP_CHECKSIGVERIFY,
                      *([OP_3DUP, OP_CSFS, OP_DROP] * n),
                      OP_2DROP, OP_2DROP, OP_1)

    s = budget_script(n)
    sig = tx_sign(s, 0x01, annex=annex, sibling=sibling)
    control = p2tr(s, sibling)[1]
    cost = 50 * (n + 1)

    def budget_stack(pad_len):
        return [bytes(pad_len), SIG_B, M, KEY_B, sig]

    pad_len = next(
        L for L in range(253)
        if 50 + witness_size(budget_stack(L) + [s, control, annex]) == cost)
    add("CHECKSIGVERIFY and %d CSFS, budget exactly enough (witness with "
        "annex and a one-node control block path)" % n, s,
        budget_stack(pad_len), "success", annex=annex, sibling=sibling,
        budget_after=0)
    add("CHECKSIGVERIFY and %d CSFS, budget one unit short" % n, s,
        budget_stack(pad_len - 1), "fail", annex=annex, sibling=sibling,
        error="sigops budget exceeded")

    out = {
        "description": "Script path spends of one input with a leaf "
                       "version 0xc2 script. 'tx' is the transaction "
                       "without witnesses, 'spentOutputs' the outputs its "
                       "inputs spend, 'inputIndex' the input to validate "
                       "and 'witness' its witness: the initial stack, the "
                       "script, the control block and an optional annex. "
                       "'csfsActive' says whether OP_CHECKSIGFROMSTACK is "
                       "active. Defined scheme flags: 0x02 (BIP 340 "
                       "Schnorr; in the stack context over "
                       "tagged_hash(\"CHECKSIGMUX/stack\", message)); all "
                       "other flags are reserved. 'result' is 'success' or "
                       "'fail'.",
        "cases": cases,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
