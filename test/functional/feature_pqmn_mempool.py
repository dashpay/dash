#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Provider transactions of one masternode in the mempool.

A ProUpPqTx changes which keys sign for a masternode, so it waits alone for its masternode. If
whoever came first always stayed, the holder of the BLS operator key (or a forger of it) could keep
the owner's lattice keys out for good with a service update that is always pending. So a
transaction of the owner's authority sends away what waits with the operator's, pays for it, and
is itself not sent away by the operator's."""

from decimal import Decimal
from types import SimpleNamespace

import math

from test_framework.messages import COIN, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    ANCHOR_PROTX,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    block_with,
    fund_fee_addresses,
    hash_to_bytes,
    owner_update_raw,
    setup_wallets,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130


class PqmnMempoolTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self):
        """A provider transaction has no InstantSend lock, so a miner takes it after ten minutes"""
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 1)

    def waits_everywhere(self, present, absent=()):
        self.sync_mempools()
        for n in self.nodes:
            mempool = n.getrawmempool()
            assert all(t in mempool for t in present) and not any(t in mempool for t in absent)

    def run_test(self):
        node = self.nodes[0]
        bank, wallet = setup_wallets(self, node)
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        mn = PqMasternode(self, bank, wallet, 23001)
        # coins that nothing else spends: who pays a fee says nothing about who signs the payload
        fees = fund_fee_addresses(self, bank, wallet, 8)
        owner_fees = fees[6:]

        def service_update(fee_address):
            return wallet.protx("update_service", mn.pro_tx_hash, mn.service, mn.bls["secret"], "", fee_address)

        # what the ECDSA owner key signs today, kept for a node that has seen it retire
        stale_registrar = wallet.protx("update_registrar", mn.pro_tx_hash, "", wallet.getnewaddress(), "", fees[5], False)

        self.log.info("The holder of the operator key keeps a service update of the masternode pending")
        pending = service_update(fees[0])
        self.waits_everywhere([pending])

        self.log.info("The owner's first lattice keys send it away, on every node, if they pay for it")
        owner_key = PqKey(node, ROLE_OWNER)
        withdrawal = wallet.getnewaddress()
        consent = mn.sign_consent(withdrawal)
        node.prioritisetransaction(pending, 100000000)
        assert_raises_rpc_error(-26, "protx-replacement-fee", mn.pq_register, {"owner": owner_key.seed}, lock_address=withdrawal, consent=consent)
        node.prioritisetransaction(pending, -100000000)
        # a wallet pays the least fee a transaction is relayed for: that pays for the transaction and for nothing it sends away
        assert_raises_rpc_error(-26, "protx-replacement-fee", mn.pq_register, {"owner": owner_key.seed}, lock_address=withdrawal, consent=consent)
        wallet.settxfee(0.00002)
        bootstrap = mn.pq_register({"owner": owner_key.seed}, lock_address=withdrawal, consent=consent)
        self.waits_everywhere([bootstrap], absent=[pending])

        self.log.info("... and what the operator key signs does not enter while they wait, nor a second transaction of the owner")
        assert_raises_rpc_error(-26, "protx-dup", service_update, fees[1])
        assert_raises_rpc_error(-26, "protx-dup", wallet.protx, "update_registrar", mn.pro_tx_hash, "", wallet.getnewaddress(), "", owner_fees[0])
        assert_equal(node.getrawmempool(), [bootstrap])
        self.mine()
        for n in self.nodes:
            assert_equal(mn.state(n)["pq"]["ownerKeyId"], owner_key.key_id_hex)
            assert_equal(mn.state(n)["pq"]["withdrawalAddressSet"], True)

        self.log.info("A service update waits again, and a transaction of the lattice owner key sends it away as the first keys did")
        first = service_update(fees[1])
        assert_raises_rpc_error(-26, "protx-dup", service_update, fees[3])
        self.waits_everywhere([first])
        new_owner_key = PqKey(node, ROLE_OWNER)
        rotation_raw = owner_update_raw(node, bank, mn, owner_key, [new_owner_key.entry(node, ANCHOR_PROTX, hash_to_bytes(mn.pro_tx_hash))], fee=30000)

        self.log.info("... alone: inside a package nothing gives way, so no member is judged on an output that another member takes away")
        waiting, replacing = node.getrawtransaction(first, 1), node.decoderawtransaction(rotation_raw)
        inputs = [{"txid": tx["txid"], "vout": 0, "scriptPubKey": tx["vout"][0]["scriptPubKey"]["hex"], "amount": tx["vout"][0]["value"]}
                  for tx in (waiting, replacing)]
        child = node.createrawtransaction([{"txid": i["txid"], "vout": 0} for i in inputs],
                                          {bank.getnewaddress(): sum(i["amount"] for i in inputs) - Decimal("0.001")})
        child = bank.signrawtransactionwithwallet(wallet.signrawtransactionwithwallet(child, inputs)["hex"], inputs)
        assert child["complete"]
        dry_run = {result["txid"]: result for result in node.testmempoolaccept([rotation_raw, child["hex"]])}
        assert_equal(dry_run[replacing["txid"]].get("reject-reason"), "protx-replacement-in-package")
        assert not any(result.get("allowed") for result in dry_run.values())
        assert_raises_rpc_error(-26, f"{replacing['txid']} failed: protx-replacement-in-package", node.submitpackage,
                                [waiting["hex"], rotation_raw, child["hex"]])
        self.waits_everywhere([first], absent=[replacing["txid"]])
        assert_equal(len(node.getrawmempool()), 1)
        assert_equal(node.testmempoolaccept([rotation_raw])[0]["allowed"], True)
        rotation = node.sendrawtransaction(rotation_raw)
        self.waits_everywhere([rotation], absent=[first])
        assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", node.sendrawtransaction, child["hex"])

        self.mine()
        assert_equal(mn.state(node)["pq"]["ownerKeyId"], new_owner_key.key_id_hex)

        self.log.info("The operator's first keys, set with its BLS key, are of the operator's authority: they give way to the owner too")
        next_operator_key, named = (PqKey(node, ROLE_OPERATOR) for _ in range(2))

        def name_operator(key, fee=30000):
            return owner_update_raw(node, bank, mn, new_owner_key, [key.entry(node, ANCHOR_PROTX, hash_to_bytes(mn.pro_tx_hash))], fee=fee)

        assert "operatorKeyId" not in mn.state(node)["pq"]
        by_operator = mn.pq_register_operator(next_operator_key.seed, fee_address=fees[4])
        by_operator_txid = node.sendrawtransaction(by_operator)
        self.waits_everywhere([by_operator_txid])
        # the owner's transaction pays for the one it sends away and for itself
        waiting_fee = round(node.getmempoolentry(by_operator_txid)["fees"]["base"] * COIN)
        per_byte = node.getmempoolinfo()["minrelaytxfee"] * COIN / 1000
        required = waiting_fee + math.ceil(len(bytes.fromhex(name_operator(named))) * per_byte)
        assert_raises_rpc_error(-26, "protx-replacement-fee", node.sendrawtransaction, name_operator(named, fee=int(required) - 1))
        naming = node.sendrawtransaction(name_operator(named, fee=int(required) + 1000))
        self.waits_everywhere([naming], absent=[by_operator_txid])
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, by_operator)
        self.mine()
        for n in self.nodes:
            assert_equal(mn.state(n)["pq"]["operatorKeyId"], named.key_id_hex)
            assert_equal(n.getrawmempool(), [])

        self.log.info("What was sent away was signed for the masternode as it was: the block with the owner's transaction decided")
        assert_raises_rpc_error(-26, "bad-protx-pq-auth", node.sendrawtransaction, by_operator)

        self.log.info("What depends on the list at the tip is refused without a score: a peer that is a block ahead relays in good faith "
                      "what the key of its tip signed, or an update of a masternode this node does not list, and one that is "
                      "behind relays what the ECDSA owner key signed")
        behind = self.nodes[1]
        self.sync_all()
        self.disconnect_nodes(0, 1)

        def rotation_to(key, by, fee=0, masternode=mn):
            return owner_update_raw(node, bank, masternode, by, [key.entry(node, ANCHOR_PROTX, hash_to_bytes(masternode.pro_tx_hash))], fee=fee)

        next_owner_key, last_owner_key = PqKey(node, ROLE_OWNER), PqKey(node, ROLE_OWNER)
        rotation_in_block = rotation_to(next_owner_key, new_owner_key)
        # (both made before the block: a coin the block makes is no input for a node that is behind it)
        by_next_key = rotation_to(last_owner_key, next_owner_key, fee=30000)
        unlisted = rotation_to(PqKey(node, ROLE_OWNER), next_owner_key, fee=30000, masternode=SimpleNamespace(pro_tx_hash="ab" * 32))
        self.bump_mocktime(1)
        assert_equal(node.submitblock(block_with(node, rotation_in_block)), None)
        by_next_key_txid = node.sendrawtransaction(by_next_key)
        peer = behind.add_p2p_connection(P2PInterface())
        for raw, reason in ((by_next_key, "bad-protx-pq-auth"), (unlisted, "bad-protx-hash"),
                            (stale_registrar, "bad-protx-pq-ecdsa-retired")):
            with behind.assert_debug_log([reason], unexpected_msgs=["Misbehaving"]):
                peer.send_message(msg_tx(tx_from_hex(raw)))
                peer.sync_with_ping()
        assert peer.is_connected
        assert_equal(behind.getrawmempool(), [])
        peer.peer_disconnect()
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.mine()
        for n in self.nodes:
            assert_equal(n.getrawtransaction(by_next_key_txid, 1)["confirmations"], 1)
            assert_equal(n.getrawmempool(), [])

        self.log.info("Two transactions for one masternode are held apart by what waits, and members of a package do not wait yet: "
                      "a transaction with lattice keys shares a package with no other provider transaction")
        pair = [rotation_to(PqKey(node, ROLE_OWNER), last_owner_key, fee=30000) for _ in range(2)]
        for raw in pair:
            assert_equal(node.testmempoolaccept([raw])[0]["allowed"], True)
        assert_equal([result.get("package-error") for result in node.testmempoolaccept(pair)], ["package-protx-pq-not-alone"] * 2)
        node.sendrawtransaction(pair[0])
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, pair[1])


if __name__ == '__main__':
    PqmnMempoolTest().main()
