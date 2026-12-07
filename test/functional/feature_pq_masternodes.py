#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Masternodes and the treasury around the ECDSA freeze.

With post-quantum outputs active a proposal may name a post-quantum address,
and a superblock pays it; so may one whose collateral's change is at a
post-quantum address.

The freeze makes large coins that rest on ECDSA alone unspendable and
refuses provider transactions that an ECDSA or BLS key alone authorises. It
leaves the rest of what masternodes and quorums do as it was: a quorum
commitment counts against a masternode, an asset unlock and a masternode
signal for a hard fork are judged by their quorum signatures, and superblocks are paid as before (by code the freeze does not
touch). So that owners can move their payouts in time, masternodes may
be paid at post-quantum addresses from the block at which the freeze is
locked in, whatever height was set for it. feature_pq_provider_txs.py covers
the provider transactions.
"""

import json

from test_framework.blocktools import TIME_GENESIS_BLOCK, create_block, create_coinbase
from test_framework.governance import have_trigger_for_height, prepare_object
from test_framework.masternodes import check_punished
from test_framework.messages import CAssetUnlockTx, CMnEhf, COIN, CTransaction, CTxOut, tx_from_hex, uint256_to_string
from test_framework.script import CScript
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, satoshi_round

WINDOW = 10
SB_CYCLE = 20
# The freeze starts once the clock is moved past its start time
FREEZE_START = TIME_GENESIS_BLOCK + 1_000_000


class PQMasternodesTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        args = [
            "-testactivationheight=dip0024@9999",
            "-budgetparams=10:10:10",
            f"-vbparams=pqai2:0:9999999999:0:{WINDOW}:8:8:5:0",
            f"-vbparams=ecdsa_freeze:{FREEZE_START}:9999999999:0:{WINDOW}:8:8:5:0",
        ]
        self.set_dash_test_params(6, 5, [args] * 6)
        self.set_dash_llmq_test_params(5, 3)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def trigger_seen(self, height):
        """Whether any node has a trigger for the superblock at that height, voted in or not."""
        return any(json.loads(trigger["DataString"])["event_block_height"] == height
                   for node in self.nodes for trigger in node.gobject("list", "valid", "triggers").values())

    def block_from_template(self, template, pays):
        """The block of mining software that reads nothing of a payee but "payee", "script" and "amount",
        and pays the script of each payee that pays() lets through."""
        node = self.nodes[0]
        coinbase = create_coinbase(template["height"])
        coinbase.vout = []
        paid = 0
        for payee in template["masternode"] + template["superblock"]:
            assert_equal(sorted(set(payee) - {"pqPayee"}), ["amount", "payee", "script"])
            if not pays(payee):
                continue
            coinbase.vout.append(CTxOut(payee["amount"], CScript(bytes.fromhex(payee["script"]))))
            paid += payee["amount"]
        own_script = CScript(bytes.fromhex(node.getaddressinfo(node.get_deterministic_priv_key().address)["scriptPubKey"]))
        coinbase.vout.append(CTxOut(template["coinbasevalue"] - paid, own_script))
        coinbase.nVersion = 3
        coinbase.nType = 5
        coinbase.vExtraPayload = bytes.fromhex(template["coinbase_payload"])
        coinbase.rehash()
        block = create_block(int(template["previousblockhash"], 16), coinbase, ntime=template["curtime"], version=template["version"])
        block.vtx += [tx_from_hex(tx["data"]) for tx in template["transactions"]]
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def mine(self, count=1):
        for _ in range(count):
            self.bump_mocktime(1)
            superblock = (self.nodes[0].getblockcount() + 1) // SB_CYCLE * SB_CYCLE + SB_CYCLE
            seen_before = self.trigger_seen(superblock)
            self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks)
            # Masternodes make and vote on triggers when they are told of a new tip
            for node in self.nodes:
                node.syncwithvalidationinterfacequeue()
            # The masternode that a block pays makes the trigger of the coming superblock if it
            # knows of none, and each masternode votes for one trigger. Blocks made faster than a
            # trigger travels give several masternodes a trigger of their own, and then none is
            # voted in, or one is on some nodes and not yet on others when the superblock comes.
            # So the first trigger is on every node before the next block is made.
            if not seen_before and self.trigger_seen(superblock):
                self.wait_until(lambda: have_trigger_for_height(self.nodes, superblock), timeout=30)

    def mine_to_before_superblock(self):
        """Mine up to the block before the next superblock whose maturity window has not begun, so that
        its first trigger appears in a block that mine() makes. Returns its height."""
        height = self.nodes[0].getblockcount()
        superblock = height - height % SB_CYCLE + SB_CYCLE
        if superblock - height <= 10:
            superblock += SB_CYCLE
        self.mine(superblock - 1 - height)
        self.wait_until(lambda: have_trigger_for_height(self.nodes, superblock), timeout=30)
        return superblock

    def asset_unlock_reject_reason(self):
        """Why the node refuses an asset unlock that no quorum signed."""
        node = self.nodes[0]
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 9
        tx.vout = [CTxOut(COIN, bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]))]
        tx.vExtraPayload = CAssetUnlockTx(version=1, index=1, fee=70000, requestedHeight=node.getblockcount(),
                                          quorumHash=int(node.getbestblockhash(), 16), quorumSig=b"\x00" * 96).serialize()
        return node.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"]

    def mnhf_reject_reason(self):
        """Why the node refuses a signal for a hard fork that no quorum signed."""
        node = self.nodes[0]
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 7
        tx.vExtraPayload = CMnEhf(version=1, versionBit=9, quorumHash=int(node.getbestblockhash(), 16), quorumSig=b"\x00" * 96).serialize()
        return node.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"]

    def propose(self, name, amount, payee):
        node = self.nodes[0]
        proposal_time = self.mocktime
        prepared = prepare_object(node, 1, uint256_to_string(0), proposal_time, 1, name, amount, payee)
        self.mine(6)
        proposal = node.gobject("submit", "0", 1, proposal_time, prepared["hex"], prepared["collateralHash"])
        node.gobject("vote-many", proposal, "funding", "yes")
        self.wait_until(lambda: all(n.gobject("list").get(proposal, {}).get("YesCount") == self.mn_count for n in self.nodes))
        return prepared["collateralHash"]

    def superblock_pays(self, payee):
        """Mine the next superblock, and the value it pays to `payee`"""
        node = self.nodes[0]
        superblock = self.mine_to_before_superblock()
        self.mine()
        assert_equal(node.getblockcount(), superblock)
        script = node.getaddressinfo(payee)["scriptPubKey"]
        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        return sum(o["value"] for o in coinbase["vout"] if o["scriptPubKey"]["hex"] == script)

    def clone_contributions(self, cloners):
        """A DKG in which the given masternodes misbehave and are left out of the quorum."""
        others = [mn for mn in self.mninfo if mn not in cloners]
        for mn in cloners:
            mn.get_node(self).quorum("dkgsimerror", "contribution-clone", 100)
        quorum_hash = self.mine_quorum(mninfos_valid=others)
        for mn in cloners:
            mn.get_node(self).quorum("dkgsimerror", "contribution-clone", 0)
        valid = {m["proTxHash"] for m in self.nodes[0].quorum("info", 100, quorum_hash)["members"] if m["valid"]}
        assert_equal(valid, {mn.proTxHash for mn in others})

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_23_QUORUM_POSE", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        info = node.getpqinfo()
        assert_equal(info["active"], True)
        assert_equal(info["ecdsa_freeze"]["locked_in"], False)
        assert self.mocktime < FREEZE_START

        # Before there is a proposal to pay: a DKG is mined several blocks at a time, with no
        # pause for a trigger to reach every node (see mine()).
        self.log.info("Before the freeze a masternode that misbehaves in a DKG is punished")
        early_cloners = self.mninfo[:2]
        self.clone_contributions(early_cloners)
        for mn in early_cloners:
            assert check_punished(node, mn)

        self.log.info("A proposal names a post-quantum address")
        payee = node.pqgetnewaddress()
        payee_script = bytes.fromhex(node.getaddressinfo(payee)["scriptPubKey"])
        amount = satoshi_round("1.1")
        # The hash of a proposal covers the text of its address: the address has one spelling there
        assert_raises_rpc_error(-8, "post-quantum payment_address must be in lower case", prepare_object,
                                node, 1, uint256_to_string(0), self.mocktime, 1, "Proposal_PQ", amount, payee.upper())
        self.propose("Proposal_PQ", amount, payee)

        self.log.info("The superblock pays the post-quantum address")
        superblock = self.mine_to_before_superblock()
        self.bump_mocktime(1)
        template = node.getblocktemplate()
        assert_equal([p["script"] for p in template["superblock"]], [payee_script.hex()])
        # "payee" keeps to the addresses it always held. For this one it is empty, as it is
        # for a script that has no address, and the address is in a field of its own.
        assert_equal([(p["payee"], p.get("pqPayee")) for p in template["superblock"]], [("", payee)])
        assert payee.startswith("dsrt1z"), payee
        assert all("pqPayee" not in p for p in template["masternode"]), template["masternode"]
        # Mining software that takes "payee" for an address and leaves out a payee it cannot
        # read makes a block that its own node refuses: the coinbase keeps what the payee was to get
        assert_equal(node.submitblock(self.block_from_template(template, lambda p: p["payee"] != "" or p["script"] == "6a").serialize().hex()), "bad-cb-amount")
        assert_equal(node.getblockcount(), superblock - 1)
        # Mining software that pays "script", and has never heard of the new field, makes the block
        assert_equal(node.submitblock(self.block_from_template(template, lambda p: True).serialize().hex()), None)
        self.sync_blocks()
        assert_equal(node.getblockcount(), superblock)
        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        paid = [o for o in coinbase["vout"] if o["scriptPubKey"]["hex"] == payee_script.hex()]
        assert_equal(len(paid), 1)
        assert_equal(paid[0]["value"], amount)
        assert_equal(paid[0]["scriptPubKey"]["type"], "pqmerkleroot")
        assert_equal(paid[0]["scriptPubKey"]["address"], payee)

        self.log.info("An asset unlock is judged by its quorum signature")
        unlock_refused_for = self.asset_unlock_reject_reason()
        self.log.info(f"  refused for: {unlock_refused_for}")

        self.log.info("So is a masternode signal for a hard fork")
        mnhf_refused_for = self.mnhf_reject_reason()
        self.log.info(f"  refused for: {mnhf_refused_for}")

        self.log.info("No height was set from which masternodes may be paid at post-quantum addresses")
        mover = self.mninfo[4]
        pq_payout = node.pqgetnewaddress()
        fee_source = node.getnewaddress()
        node.sendtoaddress(fee_source, 1)
        self.mine()
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert_raises_rpc_error(-1, "bad-protx-payee", node.protx, "update_registrar", mover.proTxHash, "", "", pq_payout, fee_source)

        self.log.info("Once the freeze is locked in they may, so that owners can move in time")
        self.bump_mocktime(FREEZE_START - self.mocktime, update_schedulers=False)
        while not node.getpqinfo()["ecdsa_freeze"]["locked_in"]:
            self.mine()
        info = node.getpqinfo()
        assert_equal(info["ecdsa_freeze"]["active"], False)
        assert_equal(info["masternode_payouts"], True)
        node.protx("update_registrar", mover.proTxHash, "", "", pq_payout, fee_source)
        self.mine()
        assert_equal(node.protx("info", mover.proTxHash)["state"]["pqPayoutAddress"], pq_payout)

        self.log.info("What prints a payee as an address keeps that field to the addresses it always held, and has another for this one")
        listed = node.masternodelist("json")
        (outpoint,) = [key for key, entry in listed.items() if entry["proTxHash"] == mover.proTxHash]
        # "payee" is there for every masternode, as software that reads the list expects, and says
        # what the modes that print one string say of a masternode without a payee of the old kinds
        assert_equal(listed[outpoint]["payee"], "UNKNOWN")
        assert_equal(listed[outpoint]["pqPayee"], pq_payout)
        for key, entry in listed.items():
            if key != outpoint:
                assert "pqPayee" not in entry and not entry["payee"].startswith(pq_payout[:3]), entry
        for mode in ("evo", "recent"):
            for key, entry in node.masternodelist(mode).items():
                assert_equal((entry["payee"] == "UNKNOWN", entry.get("pqPayee")), (True, pq_payout) if key == outpoint else (False, None))
        assert_equal(node.masternodelist("pqpayee"), {outpoint: pq_payout})
        assert_equal(node.masternodelist("payee")[outpoint], "UNKNOWN")
        for mode in ("full", "info"):
            line = node.masternodelist(mode)[outpoint]
            assert "UNKNOWN" in line and pq_payout not in line, line
        # It can be searched for
        assert_equal(list(node.masternodelist("json", pq_payout)), [outpoint])
        assert_equal(list(node.masternodelist("pqpayee", pq_payout)), [outpoint])
        # In the list of who is paid next, where the masternode is among the next ones
        winners = node.masternode("winners", len(self.mninfo) + 2)
        assert not any(pq_payout in line for line in winners.values()), winners
        # (its line has what is left: the address of its operator's share)
        assert not any(payee.startswith(pq_payout[:2]) for line in winners.values() for payee in line.split(", ")), winners
        payments = [payee for block in node.masternode("payments", node.getbestblockhash(), -50) for m in block["masternodes"] for payee in m["payees"]]
        # "address" is there for every payee, and empty where the script has no address of the old kinds
        assert all("address" in payee for payee in payments)
        assert all(payee["address"] == "" for payee in payments if "pqAddress" in payee)
        assert not any(payee["address"].startswith(pq_payout[:3]) for payee in payments)
        # A filter that spans the payee and the status of the line it is matched against finds what it always found
        (other_outpoint, other_entry) = next((key, entry) for key, entry in listed.items() if key != outpoint)
        assert_equal(list(node.masternodelist("json", f"{other_entry['payee']} {other_entry['status']}")), [other_outpoint])
        assert_equal(list(node.masternodelist("json", f"UNKNOWN {listed[outpoint]['status']}")), [outpoint])
        for n in self.nodes:
            assert_equal(n.getpqinfo(), node.getpqinfo())

        self.log.info("The freeze comes a window later")
        while not node.getpqinfo()["ecdsa_freeze"]["active"]:
            self.mine()
        for n in self.nodes:
            assert_equal(n.getpqinfo()["ecdsa_freeze"]["active"], True)

        self.log.info("An asset unlock and a signal for a hard fork are judged as before")
        assert_equal(self.asset_unlock_reject_reason(), unlock_refused_for)
        assert_equal(self.mnhf_reject_reason(), mnhf_refused_for)

        self.log.info("A masternode that misbehaves in a DKG is punished as before")
        late_cloners = self.mninfo[2:4]
        self.clone_contributions(late_cloners)
        for mn in late_cloners:
            assert check_punished(node, mn)

        self.log.info("A proposal is made and paid as before, its collateral's change at a post-quantum address")
        late_payee = node.pqgetnewaddress()
        collateral = node.getrawtransaction(self.propose("Proposal_after_freeze", amount, late_payee), True)
        assert any(o["scriptPubKey"]["type"] == "pqmerkleroot" for o in collateral["vout"]), collateral["vout"]
        assert_equal(self.superblock_pays(late_payee), amount)

        for n in self.nodes:
            assert_equal(n.getbestblockhash(), node.getbestblockhash())

if __name__ == '__main__':
    PQMasternodesTest().main()
