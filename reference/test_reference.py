#!/usr/bin/env python3
"""Check the reference implementation against known vectors and check the
test vectors of this repository against the reference implementation.

Usage: test_reference.py PATH_TO_BIPS

PATH_TO_BIPS is a checkout of the BIPs repository; its BIP 340 test vectors
and BIP 341 wallet test vectors are used.
"""

import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bip340  # noqa: E402
from checksigmux import (Interpreter, ScriptError, Tx,  # noqa: E402
                         sig_msg)

VECTORS = os.path.join(HERE, "..", "test-vectors")


def test_bip340(bips):
    path = os.path.join(bips, "bip-0340", "test-vectors.csv")
    n = 0
    with open(path) as f:
        for row in csv.DictReader(f):
            pubkey = bytes.fromhex(row["public key"])
            message = bytes.fromhex(row["message"])
            sig = bytes.fromhex(row["signature"])
            if row["secret key"]:
                aux = bytes.fromhex(row["aux_rand"])
                got = bip340.schnorr_sign(message,
                                          bytes.fromhex(row["secret key"]),
                                          aux)
                assert got == sig, row["index"]
            try:
                ok = bip340.schnorr_verify(message, pubkey, sig)
            except ValueError:
                ok = False
            assert ok == (row["verification result"] == "TRUE"), row["index"]
            n += 1
    print("BIP 340 test vectors: %d passed" % n)


def test_bip341_sighash(bips):
    """Key path signature messages (ext_flag 0) from the BIP 341 wallet test
    vectors check SigMsg; the script path extension is the BIP 342 one."""
    path = os.path.join(bips, "bip-0341", "wallet-test-vectors.json")
    with open(path) as f:
        data = json.load(f)["keyPathSpending"][0]
    tx = Tx.parse(bytes.fromhex(data["given"]["rawUnsignedTx"]))
    spent = [(u["amountSats"], bytes.fromhex(u["scriptPubKey"]))
             for u in data["given"]["utxosSpent"]]
    n = 0
    for case in data["inputSpending"]:
        index = case["given"]["txinIndex"]
        hash_type = case["given"]["hashType"]
        m = sig_msg(tx, spent, index, hash_type, 0, None)
        # The vectors' sigMsg includes the epoch byte 0x00.
        assert (b"\x00" + m).hex() == case["intermediary"]["sigMsg"], index
        h = bip340.tagged_hash("TapSighash", b"\x00" + m)
        assert h.hex() == case["intermediary"]["sigHash"], index
        n += 1
    assert tx.serialize().hex() == data["given"]["rawUnsignedTx"]
    print("BIP 341 key path signature messages: %d passed" % n)


def test_csfs_operands():
    with open(os.path.join(VECTORS, "csfs.json")) as f:
        data = json.load(f)
    n = 0
    for case in data["cases"]:
        it = Interpreter(None, None, None,
                         defined_flags=set(data["definedFlags"]))
        it.stack = [bytes.fromhex(e) for e in case["stack"]]
        it.budget = case["budget"]
        try:
            it.op_checksigfromstack()
            got = "success"
        except ScriptError:
            got = "fail"
        assert got == case["result"], case["comment"]
        if got == "success":
            assert [e.hex() for e in it.stack] == case["stackAfter"], \
                case["comment"]
            assert it.budget == case["budgetAfter"], case["comment"]
        n += 1
    print("csfs.json: %d passed" % n)


def test_csfs_scripts():
    with open(os.path.join(VECTORS, "csfs-scripts.json")) as f:
        data = json.load(f)
    n = 0
    for case in data["cases"]:
        tx = Tx.parse(bytes.fromhex(case["tx"]))
        spent = [(o["amount"], bytes.fromhex(o["scriptPubKey"]))
                 for o in case["spentOutputs"]]
        it = Interpreter(tx, spent, case["inputIndex"],
                         csfs_active=case["csfsActive"])
        try:
            it.run([bytes.fromhex(w) for w in case["witness"]])
            got = "success"
        except ScriptError:
            got = "fail"
        assert got == case["result"], case["comment"]
        n += 1
    print("csfs-scripts.json: %d passed" % n)


def main():
    bips = sys.argv[1]
    test_bip340(bips)
    test_bip341_sighash(bips)
    test_csfs_operands()
    test_csfs_scripts()
    print("all passed")


if __name__ == "__main__":
    main()
