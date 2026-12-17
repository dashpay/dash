#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The adaptive block size limit, as an implementation independent of the node's.

A state is (control, buffer), in units of 1/256 byte. The limit of a block mined under a state
is (control + buffer) // 256 bytes."""

import random

from .blocktools import create_block, create_coinbase
from .messages import CCbTx, CTxOut, from_hex, tx_from_hex, witness_merkle_root
from .script import CScript, OP_PUSHDATA4, OP_RETURN

FRAC_BITS = 8
ZETA = 192
ZETA_DENOMINATOR = 128
DELTA = 10
CONTROL_FLOOR = 1000000 << FRAC_BITS
BUFFER_FLOOR = 1000000 << FRAC_BITS
SIGOPS_DIVISOR = 50


class AdaptiveBlockSize:
    def __init__(self, *, ceiling=8000000, gamma_reciprocal=151752, theta_reciprocal=151752):
        self.ceiling = ceiling << FRAC_BITS
        self.gamma_reciprocal = gamma_reciprocal
        self.theta_reciprocal = theta_reciprocal

    @staticmethod
    def initial():
        return (CONTROL_FLOOR, BUFFER_FLOOR)

    @staticmethod
    def limit(state):
        return (state[0] + state[1]) >> FRAC_BITS

    @staticmethod
    def sigops_limit(state):
        return AdaptiveBlockSize.limit(state) // SIGOPS_DIVISOR

    def next(self, state, counted):
        """State of the block after one mined under `state` whose transactions other than the coinbase take `counted` bytes."""
        control, buffer = state
        size = min(counted << FRAC_BITS, control + buffer)
        amplified = ZETA * size // ZETA_DENOMINATOR
        decay = buffer // self.theta_reciprocal
        if amplified > control:
            to_add = amplified - control
            add_max = ZETA * (control + buffer) // ZETA_DENOMINATOR - control
            scaling = (ZETA * buffer // ZETA_DENOMINATOR) * to_add // add_max
            new_control = control + (to_add - scaling) // self.gamma_reciprocal
            new_buffer = buffer - decay + (new_control - control) * DELTA
        else:
            new_control = max(control - (control - amplified) // self.gamma_reciprocal, CONTROL_FLOOR)
            new_buffer = buffer - decay
        new_control = min(new_control, self.ceiling - BUFFER_FLOOR)
        new_buffer = min(max(new_buffer, BUFFER_FLOOR), self.ceiling - new_control)
        return (new_control, new_buffer)


MAX_TX_SIZE = 100000


def split_sizes(total, *, largest=MAX_TX_SIZE - 1000, smallest=1000):
    """Sizes of transactions that add up to `total` bytes, each one that pad_tx_to() can make."""
    count = -(-total // largest)
    sizes = [total // count] * count
    sizes[0] += total - sum(sizes)
    assert all(smallest <= size <= MAX_TX_SIZE for size in sizes)
    return sizes


def pad_tx_to(tx, size, *, compressible=True):
    """Give tx one more output, of data, so that it serializes to exactly `size` bytes.

    The data is zeros, which a node that compresses its block files stores in next to no space,
    or random bytes, which it cannot compress."""
    tx.vout.append(CTxOut(0, CScript([OP_RETURN])))
    base = len(tx.serialize()) - 2
    # The output's script is preceded by its length, which takes 1, 3 or 5 bytes
    for length_size, lowest, highest in ((1, 1, 252), (3, 253, 0xffff), (5, 0x10000, MAX_TX_SIZE)):
        script_size = size - base - length_size
        if lowest <= script_size <= highest:
            break
    else:
        raise AssertionError(f"no padding makes a transaction of {size} bytes")
    if script_size >= 6:
        # One push of data, so that none of it reads as an operation
        data = bytes(script_size - 6) if compressible else random.randbytes(script_size - 6)
        script = bytes([OP_RETURN, OP_PUSHDATA4]) + len(data).to_bytes(4, "little") + data
    else:
        script = bytes([OP_RETURN]) + bytes(script_size - 1)
    tx.vout[-1].scriptPubKey = CScript(script)
    tx.rehash()
    assert len(tx.serialize()) == size
    return tx


def block_from_template(node, txs, *, change_cbtx=None, change_payload=None):
    """A solved block on node's tip that holds `txs` after its block template's transactions.

    With an empty mempool the template holds only what the block must hold, such as quorum
    commitments. The coinbase payload is the template's, with the fields that depend on the block's
    own transactions set as a miner that changes a template's transactions must set them."""
    assert node.getrawmempool() == []
    tmpl = node.getblocktemplate()
    tmpl_txs = [tx_from_hex(tx["data"]) for tx in tmpl["transactions"]]
    coinbase = create_coinbase(tmpl["height"], nValue=1)
    for payment in tmpl.get("masternode", []) + tmpl.get("superblock", []):
        coinbase.vout.append(CTxOut(payment["amount"], bytes.fromhex(payment["script"])))
    coinbase.nVersion = 3
    coinbase.nType = 5
    cbtx = from_hex(CCbTx(), tmpl["coinbase_payload"])
    if cbtx.nVersion >= 5:
        assert cbtx.blockSizeCounted == sum(tx.get_vsize() for tx in tmpl_txs)
        cbtx.blockSizeCounted += sum(tx.get_vsize() for tx in txs)
    if cbtx.nVersion >= 6:
        assert cbtx.merkleRootWitnesses == witness_merkle_root(tmpl_txs)
        cbtx.merkleRootWitnesses = witness_merkle_root(tmpl_txs + txs)
    if change_cbtx:
        change_cbtx(cbtx)
    coinbase.vExtraPayload = cbtx.serialize()
    if change_payload:
        coinbase.vExtraPayload = change_payload(coinbase.vExtraPayload)
    coinbase.rehash()
    block = create_block(tmpl=tmpl, coinbase=coinbase, txlist=tmpl_txs + txs)
    block.solve()
    return block
