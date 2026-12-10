"""Test-only reference implementation of leaf version 0xc2 (CHECKSIGMUX) with
OP_CHECKSIGFROMSTACK (csfs-0xc2.mediawiki).

It executes the script path spend of one input with a leaf version 0xc2
script:

* decoding the script, including the OP_SUCCESSx rule of BIP 342;
* the limits on the initial stack, pushes and stack size;
* the signature opcodes OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD and,
  if activated, OP_CHECKSIGFROMSTACK, with scheme flag dispatch, reserved
  flags and the sigops budget;
* the signature messages of BIP 341 and BIP 342 with key_version = flag;
* the opcodes in OPCODE_NAMES, which are enough for the test vectors.

It does not check the Taproot commitment of the control block, and it does
not validate anything outside the script execution of the one input. Opcodes
it does not implement raise NotImplementedError when executed; they never
pass silently. Defined scheme flags: 0x02 (BIP 340 Schnorr).

This code is slow and not constant time. It is meant for producing and
checking test vectors, not for use with real keys.
"""

import hashlib

from bip340 import schnorr_verify, tagged_hash

LEAF_VERSION = 0xc2
MAX_ELEMENT_SIZE = 6000
MAX_STACK_SIZE = 1000
VALID_HASH_TYPES = {0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83}  # BIP 341
SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ANYONECANPAY = 0x02, 0x03, 0x80

OP_SUCCESS = ({80, 98} | set(range(126, 130)) | set(range(131, 135)) |
              {137, 138, 141, 142} | set(range(149, 154)) |
              set(range(187, 255)))
OP_CHECKSIGFROMSTACK = 0xcc

OPCODE_NAMES = {
    0x00: "OP_0", 0x4c: "OP_PUSHDATA1", 0x4d: "OP_PUSHDATA2",
    0x4e: "OP_PUSHDATA4", 0x4f: "OP_1NEGATE", 0x61: "OP_NOP",
    0x63: "OP_IF", 0x64: "OP_NOTIF", 0x67: "OP_ELSE", 0x68: "OP_ENDIF",
    0x69: "OP_VERIFY", 0x6a: "OP_RETURN", 0x6b: "OP_TOALTSTACK",
    0x6c: "OP_FROMALTSTACK", 0x6d: "OP_2DROP", 0x6e: "OP_2DUP",
    0x6f: "OP_3DUP", 0x75: "OP_DROP", 0x76: "OP_DUP", 0x77: "OP_NIP",
    0x78: "OP_OVER", 0x7c: "OP_SWAP", 0x82: "OP_SIZE", 0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY", 0x8b: "OP_1ADD", 0x91: "OP_NOT",
    0x93: "OP_ADD", 0x9c: "OP_NUMEQUAL", 0x9d: "OP_NUMEQUALVERIFY",
    0xa8: "OP_SHA256", 0xab: "OP_CODESEPARATOR", 0xac: "OP_CHECKSIG",
    0xad: "OP_CHECKSIGVERIFY", 0xae: "OP_CHECKMULTISIG",
    0xaf: "OP_CHECKMULTISIGVERIFY", 0xba: "OP_CHECKSIGADD",
    0xcc: "OP_CHECKSIGFROMSTACK",
}
OPCODE_NAMES.update({0x50 + i: "OP_%d" % i for i in range(1, 17)})


class ScriptError(Exception):
    """Script execution fails."""


def sha256(b):
    return hashlib.sha256(b).digest()


# Serialization.

def ser_compact_size(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_string(b):
    return ser_compact_size(len(b)) + b


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def read(self, n):
        if self.pos + n > len(self.data):
            raise ValueError("truncated")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def int(self, n):
        return int.from_bytes(self.read(n), "little")

    def compact_size(self):
        n = self.int(1)
        if n < 0xfd:
            return n
        return self.int({0xfd: 2, 0xfe: 4, 0xff: 8}[n])

    def string(self):
        return self.read(self.compact_size())


class Tx:
    """A transaction without witnesses."""

    def __init__(self, version, inputs, outputs, locktime):
        self.version = version
        self.inputs = inputs    # [(outpoint: 36 bytes, sequence: int)]
        self.outputs = outputs  # [(amount: int, scriptPubKey: bytes)]
        self.locktime = locktime

    @classmethod
    def parse(cls, raw):
        r = Reader(raw)
        version = r.int(4)
        inputs = []
        for _ in range(r.compact_size()):
            outpoint = r.read(36)
            r.string()  # scriptSig
            inputs.append((outpoint, r.int(4)))
        outputs = [(r.int(8), r.string()) for _ in range(r.compact_size())]
        locktime = r.int(4)
        if r.pos != len(raw):
            raise ValueError("trailing data")
        return cls(version, inputs, outputs, locktime)

    def serialize(self):
        b = self.version.to_bytes(4, "little")
        b += ser_compact_size(len(self.inputs))
        for outpoint, sequence in self.inputs:
            b += outpoint + b"\x00" + sequence.to_bytes(4, "little")
        b += ser_compact_size(len(self.outputs))
        for amount, spk in self.outputs:
            b += amount.to_bytes(8, "little") + ser_string(spk)
        return b + self.locktime.to_bytes(4, "little")


def ser_output(amount, spk):
    return amount.to_bytes(8, "little") + ser_string(spk)


# Signature messages (BIP 341, BIP 342).

def sig_msg(tx, spent, index, hash_type, ext_flag, annex):
    """SigMsg(hash_type, ext_flag) of BIP 341. spent lists the outputs spent
    by all inputs as (amount, scriptPubKey). Raises ScriptError for the
    cases BIP 341 makes invalid."""
    if hash_type not in VALID_HASH_TYPES:
        raise ScriptError("invalid hash_type")
    base = hash_type & 3
    acp = hash_type & SIGHASH_ANYONECANPAY
    if base == SIGHASH_SINGLE and index >= len(tx.outputs):
        raise ScriptError("SIGHASH_SINGLE without a corresponding output")
    m = bytes([hash_type])
    m += tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    if not acp:
        m += sha256(b"".join(op for op, _ in tx.inputs))
        m += sha256(b"".join(a.to_bytes(8, "little") for a, _ in spent))
        m += sha256(b"".join(ser_string(s) for _, s in spent))
        m += sha256(b"".join(s.to_bytes(4, "little") for _, s in tx.inputs))
    if base not in (SIGHASH_NONE, SIGHASH_SINGLE):
        m += sha256(b"".join(ser_output(a, s) for a, s in tx.outputs))
    m += bytes([ext_flag * 2 + (annex is not None)])
    if acp:
        outpoint, sequence = tx.inputs[index]
        amount, spk = spent[index]
        m += outpoint + amount.to_bytes(8, "little") + ser_string(spk)
        m += sequence.to_bytes(4, "little")
    else:
        m += index.to_bytes(4, "little")
    if annex is not None:
        m += sha256(ser_string(annex))
    if base == SIGHASH_SINGLE:
        m += sha256(ser_output(*tx.outputs[index]))
    return m


def tapleaf_hash(script, leaf_version=LEAF_VERSION):
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_string(script))


# Signature schemes: verify(context, pubkey_data, signature_data, message)
# returns (ok, sigops cost).

def schnorr_stack_cost(message):
    if len(message) <= 520:
        return 50
    return 50 + (len(message) - 520 + 127) // 128


# Tag of the stack context of flag 0x02, which separates it from the
# transaction context (TapSighash).
SCHNORR_STACK_TAG = "CHECKSIGMUX/stack"


def verify_schnorr(context, pubkey_data, signature_data, message):
    """Flag 0x02 (schnorr-bip340.mediawiki)."""
    if context == "transaction":
        cost = 50
    else:
        cost = schnorr_stack_cost(message)
        message = tagged_hash(SCHNORR_STACK_TAG, message)
    if len(pubkey_data) != 32 or len(signature_data) != 64:
        return False, cost
    return schnorr_verify(message, pubkey_data, signature_data), cost


SCHEMES = {0x02: verify_schnorr}


# Script numbers and booleans.

def decode_num(b, max_size=4):
    if len(b) > max_size:
        raise ScriptError("number too large")
    if not b:
        return 0
    n = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(n & ~(0x80 << (8 * (len(b) - 1))))
    return n


def encode_num(n):
    if n == 0:
        return b""
    neg, n = n < 0, abs(n)
    b = n.to_bytes((n.bit_length() + 7) // 8, "little")
    if b[-1] & 0x80:
        b += b"\x80" if neg else b"\x00"
    elif neg:
        b = b[:-1] + bytes([b[-1] | 0x80])
    return b


def cast_to_bool(b):
    for i, c in enumerate(b):
        if c != 0:
            return not (i == len(b) - 1 and c == 0x80)
    return False


def decode_ops(script):
    """Yield (opcode, pushed data or None). Raises ScriptError when a push
    runs past the end of the script."""
    pc = 0
    while pc < len(script):
        op = script[pc]
        pc += 1
        if op <= 0x4e:
            if op < 0x4c:
                size = op
            else:
                width = {0x4c: 1, 0x4d: 2, 0x4e: 4}[op]
                if pc + width > len(script):
                    raise ScriptError("bad opcode")
                size = int.from_bytes(script[pc:pc + width], "little")
                pc += width
            if pc + size > len(script):
                raise ScriptError("bad opcode")
            yield op, script[pc:pc + size]
            pc += size
        else:
            yield op, None


class Interpreter:
    """Executes one leaf version 0xc2 script path spend."""

    def __init__(self, tx, spent, index, csfs_active=True,
                 defined_flags=frozenset(SCHEMES)):
        self.tx, self.spent, self.index = tx, spent, index
        self.csfs_active = csfs_active
        self.defined_flags = set(defined_flags)
        assert self.defined_flags <= set(SCHEMES)
        self.stack, self.altstack = [], []
        self.budget = 0
        self.script = b""
        self.annex = None
        self.codesep_pos = 0xffffffff

    # Signature opcodes.

    def message(self, hash_type, flag):
        msg = sig_msg(self.tx, self.spent, self.index, hash_type, 1,
                      self.annex)
        ext = (tapleaf_hash(self.script) + bytes([flag]) +
               self.codesep_pos.to_bytes(4, "little"))
        return tagged_hash("TapSighash", b"\x00" + msg + ext)

    def charge(self, cost):
        self.budget -= cost
        if self.budget < 0:
            raise ScriptError("sigops budget exceeded")

    def check_tx_signature(self, signature, pubkey):
        """Common part of OP_CHECKSIG and OP_CHECKSIGADD: returns True
        (counted as success) or False (empty signature)."""
        if len(pubkey) == 0:
            raise ScriptError("empty public key")
        if len(signature) == 0:
            return False
        flag, pubkey_data = pubkey[0], pubkey[1:]
        if flag not in self.defined_flags:
            return True
        signature_data, hash_type = signature[:-1], signature[-1]
        if hash_type not in VALID_HASH_TYPES - {0x00}:
            raise ScriptError("invalid hash_type")
        message = self.message(hash_type, flag)
        ok, cost = SCHEMES[flag]("transaction", pubkey_data, signature_data,
                                 message)
        self.charge(cost)
        if not ok:
            raise ScriptError("invalid signature")
        return True

    def pop(self, n=1):
        if len(self.stack) < n:
            raise ScriptError("stack underflow")
        items = self.stack[-n:]
        del self.stack[-n:]
        return items

    def op_checksig(self):
        signature, pubkey = self.pop(2)
        ok = self.check_tx_signature(signature, pubkey)
        self.stack.append(b"\x01" if ok else b"")

    def op_checksigadd(self):
        signature, n, pubkey = self.pop(3)
        if len(pubkey) == 0:
            raise ScriptError("empty public key")
        n = decode_num(n)
        ok = self.check_tx_signature(signature, pubkey)
        self.stack.append(encode_num(n + 1 if ok else n))

    def op_checksigfromstack(self):
        if len(self.stack) < 3:
            raise ScriptError("stack underflow")
        signature, message, pubkey = self.pop(3)
        if len(pubkey) == 0:
            raise ScriptError("empty public key")
        if len(signature) == 0:
            self.stack.append(b"")
            return
        flag, pubkey_data = pubkey[0], pubkey[1:]
        if flag not in self.defined_flags:
            self.stack.append(b"\x01")
            return
        ok, cost = SCHEMES[flag]("stack", pubkey_data, signature, message)
        self.charge(cost)
        if not ok:
            raise ScriptError("invalid signature")
        self.stack.append(b"\x01")

    # Script execution.

    def run(self, witness):
        """Validate the script path spend of the input with this witness
        (stack elements, script, control block and an optional annex).
        Returns normally on success and raises ScriptError on failure."""
        witness = list(witness)
        self.budget = 50 + len(ser_compact_size(len(witness)) +
                               b"".join(ser_string(w) for w in witness))
        if len(witness) >= 2 and witness[-1][:1] == b"\x50":
            self.annex = witness.pop()
        if len(witness) < 2:
            raise ScriptError("witness too small for a script path spend")
        control = witness.pop()
        self.script = witness.pop()
        if len(control) < 33 or len(control) > 33 + 32 * 128 or \
                (len(control) - 33) % 32 or control[0] & 0xfe != LEAF_VERSION:
            raise ScriptError("control block is not for leaf version 0xc2")
        success_ops = OP_SUCCESS - ({OP_CHECKSIGFROMSTACK}
                                    if self.csfs_active else set())
        for op, _ in decode_ops(self.script):
            if op in success_ops:
                return
        if len(witness) > MAX_STACK_SIZE:
            raise ScriptError("stack size")
        if any(len(w) > MAX_ELEMENT_SIZE for w in witness):
            raise ScriptError("initial stack element too large")
        self.stack = witness
        self.execute()
        if len(self.stack) != 1:
            raise ScriptError("stack must have exactly one element")
        if not cast_to_bool(self.stack[0]):
            raise ScriptError("script evaluated to false")

    def execute(self):
        exec_stack = []
        for pos, (op, data) in enumerate(decode_ops(self.script)):
            executing = all(exec_stack)
            if data is not None and len(data) > MAX_ELEMENT_SIZE:
                raise ScriptError("push too large")
            if data is not None:
                if executing:
                    self.stack.append(data)
            elif op in (0x65, 0x66):
                # OP_VERIF and OP_VERNOTIF fail even when not executed.
                raise ScriptError("bad opcode")
            elif op in (0x63, 0x64):  # OP_IF, OP_NOTIF
                value = False
                if executing:
                    (cond,) = self.pop()
                    if cond not in (b"", b"\x01"):
                        raise ScriptError("MINIMALIF")
                    value = (cond == b"\x01") == (op == 0x63)
                exec_stack.append(value)
            elif op == 0x67:  # OP_ELSE
                if not exec_stack:
                    raise ScriptError("unbalanced conditional")
                exec_stack[-1] = not exec_stack[-1]
            elif op == 0x68:  # OP_ENDIF
                if not exec_stack:
                    raise ScriptError("unbalanced conditional")
                exec_stack.pop()
            elif executing:
                self.execute_op(op, pos)
            if len(self.stack) + len(self.altstack) > MAX_STACK_SIZE:
                raise ScriptError("stack size")
        if exec_stack:
            raise ScriptError("unbalanced conditional")

    def execute_op(self, op, pos):
        s = self.stack
        if op == 0x4f or 0x51 <= op <= 0x60:
            s.append(encode_num(op - 0x50))
        elif op == 0x61:
            pass
        elif op == 0x69:
            (v,) = self.pop()
            if not cast_to_bool(v):
                raise ScriptError("OP_VERIFY failed")
        elif op == 0x6a:
            raise ScriptError("OP_RETURN")
        elif op == 0x6b:
            self.altstack.append(self.pop()[0])
        elif op == 0x6c:
            if not self.altstack:
                raise ScriptError("altstack underflow")
            s.append(self.altstack.pop())
        elif op == 0x6d:
            self.pop(2)
        elif op == 0x6e:
            s.extend(self.pop(2) * 2)
        elif op == 0x6f:
            s.extend(self.pop(3) * 2)
        elif op == 0x75:
            self.pop()
        elif op == 0x76:
            s.extend(self.pop() * 2)
        elif op == 0x77:
            a, b = self.pop(2)
            s.append(b)
        elif op == 0x78:
            a, b = self.pop(2)
            s.extend([a, b, a])
        elif op == 0x7c:
            a, b = self.pop(2)
            s.extend([b, a])
        elif op == 0x82:
            (a,) = self.pop()
            s.extend([a, encode_num(len(a))])
        elif op in (0x87, 0x88):
            a, b = self.pop(2)
            s.append(b"\x01" if a == b else b"")
            if op == 0x88 and not cast_to_bool(self.pop()[0]):
                raise ScriptError("OP_EQUALVERIFY failed")
        elif op in (0x8b, 0x91):
            (a,) = self.pop()
            a = decode_num(a)
            s.append(encode_num(a + 1 if op == 0x8b else int(a == 0)))
        elif op in (0x93, 0x9c, 0x9d):
            a, b = (decode_num(x) for x in self.pop(2))
            s.append(encode_num(a + b if op == 0x93 else int(a == b)))
            if op == 0x9d and not cast_to_bool(self.pop()[0]):
                raise ScriptError("OP_NUMEQUALVERIFY failed")
        elif op == 0xa8:
            s.append(sha256(self.pop()[0]))
        elif op == 0xab:
            self.codesep_pos = pos
        elif op in (0xac, 0xad):
            self.op_checksig()
            if op == 0xad and not cast_to_bool(self.pop()[0]):
                raise ScriptError("OP_CHECKSIGVERIFY failed")
        elif op in (0xae, 0xaf):
            raise ScriptError("OP_CHECKMULTISIG is disabled")
        elif op == 0xba:
            self.op_checksigadd()
        elif op == OP_CHECKSIGFROMSTACK and self.csfs_active:
            self.op_checksigfromstack()
        else:
            raise NotImplementedError("opcode 0x%02x" % op)
