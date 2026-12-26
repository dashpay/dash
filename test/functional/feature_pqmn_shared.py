#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lattice keys of a shared masternode. It has no owner key of any kind, so the operator's key
is the one lattice key it can have: its operator sets it with its BLS key, and a change of
operator by the share owners removes it."""

from test_framework.messages import COIN, tx_from_hex
from test_framework.pqmn import (
    pqai_args,
    NoClockJumpInFlight,
    ANCHOR_PROTX,
    ANCHOR_REGISTRATION,
    AUTH_ECDSA_OWNER,
    CProUpPqTx,
    PqKey,
    ROLE_BLS24_OPERATOR,
    ROLE_OPERATOR,
    ROLE_OWNER,
    TX_TYPE_PROUPPQ,
    block_with,
    hash_to_bytes,
    inputs_hash,
    make_special_tx,
    registration_anchor,
    ser_proregtx_pq_section,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, initialize_datadir, p2p_port, softfork_active

PQMN_HEIGHT = 150


class PqmnSharedTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[
            pqai_args(PQMN_HEIGHT),
            f"-vbparams=evo_shares:{self.mocktime}:999999999999:0:10:8:6:5:0",
        ]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count=1):
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], count, sync_fun=self.no_op)

    def fee_address(self):
        address = self.nodes[0].getnewaddress()
        self.nodes[0].sendtoaddress(address, 1)
        self.mine()
        return address

    def prepared_registration(self, port, operator_pubkey, fee_rate=0.0001, pq_keys=None, voting_address=None):
        """(raw transaction with the consent of both share owners, voting address)"""
        node = self.nodes[0]
        funded = tx_from_hex(node.fundrawtransaction(node.createrawtransaction([], {node.getnewaddress(): 1000}),
                                                     {"feeRate": fee_rate})["hex"])
        funded.vout = [out for out in funded.vout if out.nValue != 1000 * COIN]
        shares = [{"amount": amount * COIN, "refundAddress": node.getnewaddress(), "ownerAddress": node.getnewaddress()}
                  for amount in (600, 400)]
        voting_address = voting_address or node.getnewaddress()
        prepared = node.protx("shared_register_prepare", funded.serialize().hex(), shares, f"127.0.0.1:{p2p_port(port)}",
                              operator_pubkey, voting_address, 0, 30, 50 * COIN, *([] if pq_keys is None else [pq_keys]))
        self.prepare_warning = prepared.get("warning", "")
        signatures = node.protx("shared_sign", prepared["tx"])["signatures"]
        return node.protx("shared_combine", prepared["tx"], signatures), voting_address

    def with_keys(self, raw_tx, keys):
        """The registration with a lattice section its share owners did not see"""
        tx = tx_from_hex(raw_tx)
        tx.vExtraPayload += ser_proregtx_pq_section(keys)
        signed = self.nodes[0].signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return signed["hex"]

    def run_test(self):
        node = self.nodes[0]
        assert softfork_active(node, "v24")

        self.log.info("Before the deployment is active a registration with a section is no shared registration to the relay policy")
        assert node.getblockcount() < PQMN_HEIGHT - 5
        early_bls = node.bls("generate")
        raw, voting_address = self.prepared_registration(4, early_bls["public"])
        anchor = registration_anchor(b"\x00" * 20, bytes.fromhex(early_bls["public"]), address_to_scriptpubkey(voting_address)[3:23])
        with_section = self.with_keys(raw, [PqKey(node, ROLE_OPERATOR).entry(node, ANCHOR_REGISTRATION, anchor)])
        assert_raises_rpc_error(-26, "scriptpubkey", node.sendrawtransaction, with_section)
        assert_equal(node.submitblock(block_with(node, with_section)), "bad-shared-collateral-create")
        for command, args in (("shared_sign", []), ("shared_combine", [[]])):
            assert_raises_rpc_error(-8, "transaction is not a shared masternode registration", node.protx, command, with_section, *args)

        if node.getblockcount() <= PQMN_HEIGHT:
            self.mine(PQMN_HEIGHT - node.getblockcount() + 1)
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]

        self.log.info("A shared masternode is registered as it always was")
        bls = node.bls("generate")
        raw, _ = self.prepared_registration(5, bls["public"])
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        pro_tx_hash = node.sendrawtransaction(signed["hex"])
        self.mine()
        state = node.protx("info", pro_tx_hash)["state"]
        assert "pq" not in state
        status = node.protx("pq_status")
        assert_equal((status["total"], status["operatorKey"]), (1, 0))

        self.log.info("It has no owner key, so nobody registers an owner key or a withdrawal address for it")
        owner_key = PqKey(node, ROLE_OWNER)
        anchor = hash_to_bytes(pro_tx_hash)
        for lock_op, script in ((0, b""), (1, address_to_scriptpubkey(node.getnewaddress()))):
            payload = CProUpPqTx(pro_tx_hash, AUTH_ECDSA_OWNER, keys=[owner_key.entry(node, ANCHOR_PROTX, anchor)],
                                 lock_op=lock_op, script_lock=script)
            payload.vchSig = b"\x1f" + b"\x01" * 64
            if lock_op == 1:
                payload.collateralSig = payload.vchSig  # an address comes with a consent: of the right size here, so that who signs is what is judged

            def unsigned_payload(tx, payload=payload):
                payload.inputsHash = inputs_hash(tx)
                return payload.serialize()

            raw = make_special_tx(node, TX_TYPE_PROUPPQ, unsigned_payload)
            assert_raises_rpc_error(-26, "bad-protx-pq-auth", node.sendrawtransaction, raw)
            assert_equal(node.submitblock(block_with(node, raw)), "bad-protx-pq-auth")
        assert_raises_rpc_error(None, "", node.protx, "pq_register", pro_tx_hash, {"owner": owner_key.seed}, "",
                                self.fee_address(), True)

        self.log.info("Its operator sets the lattice operator key with its BLS key, and that is every key it needs")
        operator_key = PqKey(node, ROLE_OPERATOR)
        node.protx("pq_register_operator", pro_tx_hash, bls["secret"], operator_key.seed, self.fee_address(), True)
        self.mine()
        first_key_height = node.getblockcount()
        assert_equal(node.protx("info", pro_tx_hash)["state"]["pq"],
                     {"operatorKeyId": operator_key.key_id_hex, "operatorKeyHeight": first_key_height,
                      "classicalAuthHeight": first_key_height, "withdrawalAddressSet": False})
        status = node.protx("pq_status")
        assert_equal((status["operatorKey"], status["ownerKey"]), (1, 0))

        self.log.info("... and cannot replace it with its BLS key once it is set: the share owners reset the operator")
        replacement = PqKey(node, ROLE_OPERATOR)
        assert_raises_rpc_error(-8, "the operator's keys are set already", node.protx, "pq_register_operator", pro_tx_hash,
                                bls["secret"], replacement.seed, self.fee_address(), True)

        self.log.info("The share owners change the operator: the lattice key of the old one goes with its BLS key")
        new_bls = node.bls("generate")
        prepared = node.protx("shared_update_registrar_prepare", pro_tx_hash, new_bls["public"], "", self.fee_address())
        signatures = node.protx("shared_sign", prepared["tx"])["signatures"]
        node.sendrawtransaction(node.protx("shared_combine", prepared["tx"], signatures))
        self.mine()
        state = node.protx("info", pro_tx_hash)["state"]
        assert_equal(state["pubKeyOperator"], new_bls["public"])
        # what is left says when ECDSA keys last decided about the operator's lattice key
        assert_equal(state["pq"], {"classicalAuthHeight": node.getblockcount(), "withdrawalAddressSet": False})
        assert_equal(node.protx("pq_status")["operatorKey"], 0)
        assert_raises_rpc_error(None, "", node.protx, "pq_register_operator", pro_tx_hash, bls["secret"],
                                operator_key.seed, self.fee_address(), True)
        node.protx("pq_register_operator", pro_tx_hash, new_bls["secret"], operator_key.seed, self.fee_address(), True)
        self.mine()
        assert_equal(node.protx("info", pro_tx_hash)["state"]["pq"]["operatorKeyId"], operator_key.key_id_hex)

        self.log.info("A registration of a shared masternode carries no owner or voting key")
        second_bls = node.bls("generate")
        raw, voting_address = self.prepared_registration(6, second_bls["public"], fee_rate=0.0003)
        voting_key_id = address_to_scriptpubkey(voting_address)[3:23]
        anchor = registration_anchor(b"\x00" * 20, bytes.fromhex(second_bls["public"]), voting_key_id)
        with_owner = self.with_keys(raw, [owner_key.entry(node, ANCHOR_REGISTRATION, anchor)])
        assert_raises_rpc_error(-26, "bad-protx-pq-shared", node.sendrawtransaction, with_owner)
        assert_equal(node.submitblock(block_with(node, with_owner)), "bad-protx-pq-shared")

        self.log.info("... and an operator key only if the share owners consented to it")
        with_operator = self.with_keys(raw, [replacement.entry(node, ANCHOR_REGISTRATION, anchor)])
        assert_raises_rpc_error(-26, "bad-protx-shares-sig", node.sendrawtransaction, with_operator)
        assert_equal(node.submitblock(block_with(node, with_operator)), "bad-protx-shares-sig")

        def register(port, fee_rate, pq_keys=None, bls_public=None, voting_address=None):
            raw = self.prepared_registration(port, bls_public or node.bls("generate")["public"], fee_rate, pq_keys, voting_address)[0]
            signed = node.signrawtransactionwithwallet(raw)
            assert signed["complete"]
            return signed["hex"]

        self.log.info("... which they do when the registration is prepared with it")
        consented_key = PqKey(node, ROLE_OPERATOR)
        with_key = node.sendrawtransaction(register(7, 0.0005, {"operator": consented_key.seed}))
        without_key = node.sendrawtransaction(register(8, 0.0007))
        late_bls = node.bls("generate")
        key_at_deadline = node.sendrawtransaction(register(11, 0.0013, bls_public=late_bls["public"]))
        # ... the key also as its public key and the proof of possession its operator made for the
        # registration, which a shared one names by its voting address and no owner address
        popped_key, popped_bls, popped_voting = PqKey(node, ROLE_OPERATOR), node.bls("generate")["public"], node.getnewaddress()
        pop = node.protx("pq_pop_registration", "operator", popped_key.seed, "", popped_bls, popped_voting)
        with_popped_key = node.sendrawtransaction(register(16, 0.0009, {"operator": {"publicKey": pop["publicKey"], "pop": pop["pop"]}},
                                                           bls_public=popped_bls, voting_address=popped_voting))
        # ... and its BLS24-509 key, with the lattice key or alone
        both_keys = (PqKey(node, ROLE_OPERATOR), PqKey(node, ROLE_BLS24_OPERATOR))
        bls24_alone = PqKey(node, ROLE_BLS24_OPERATOR)
        with_both = node.sendrawtransaction(register(17, 0.0010, {"operator": both_keys[0].seed, "operatorBls24": both_keys[1].seed}))
        assert "without its lattice key" not in self.prepare_warning
        alone_bls = node.bls("generate")
        with_bls24_alone = node.sendrawtransaction(register(18, 0.0012, {"operatorBls24": bls24_alone.seed}, bls_public=alone_bls["public"]))
        # ... of which the share owners are warned: nobody can add the lattice key to it
        assert "without its lattice key" in self.prepare_warning
        self.mine()
        assert_raises_rpc_error(-8, "the operator's keys are set already", node.protx, "pq_register_operator", with_bls24_alone,
                                alone_bls["secret"], PqKey(node, ROLE_OPERATOR).seed, self.fee_address(), True)
        # ... so the wallet of an operator does not set it alone
        assert_raises_rpc_error(-8, "gives its lattice key with its BLS24-509 key", node.protx, "pq_register_operator", key_at_deadline,
                                late_bls["secret"], "", self.fee_address(), True, PqKey(node, ROLE_BLS24_OPERATOR).seed)
        pq = node.protx("info", with_both)["state"]["pq"]
        assert_equal((pq["operatorKeyId"], pq["pubKeyOperatorBls24"]), (both_keys[0].key_id_hex, both_keys[1].pubkey.hex()))
        pq = node.protx("info", with_bls24_alone)["state"]["pq"]
        assert_equal((pq.get("operatorKeyId"), pq["pubKeyOperatorBls24"]), (None, bls24_alone.pubkey.hex()))
        # ... which goes with the operator when the share owners appoint another
        prepared = node.protx("shared_update_registrar_prepare", with_bls24_alone, node.bls("generate")["public"], "",
                              self.fee_address())
        node.sendrawtransaction(node.protx("shared_combine", prepared["tx"], node.protx("shared_sign", prepared["tx"])["signatures"]))
        self.mine()
        assert_equal(node.protx("info", with_bls24_alone)["state"]["pq"],
                     {"classicalAuthHeight": node.getblockcount(), "withdrawalAddressSet": False})
        assert_equal(node.protx("info", with_key)["state"]["pq"]["operatorKeyId"], consented_key.key_id_hex)
        assert_equal(node.protx("info", with_popped_key)["state"]["pq"]["operatorKeyId"], popped_key.key_id_hex)
        assert "pq" not in node.protx("info", without_key)["state"]

        self.log.info("... of a shared EvoNode as well")
        assert softfork_active(node, "evo_shares")
        funded = tx_from_hex(node.fundrawtransaction(node.createrawtransaction([], {node.getnewaddress(): 4000}))["hex"])
        funded.vout = [out for out in funded.vout if out.nValue != 4000 * COIN]
        shares = [{"amount": amount * COIN, "refundAddress": node.getnewaddress(), "ownerAddress": node.getnewaddress()}
                  for amount in (3000, 1000)]
        evo_key = PqKey(node, ROLE_OPERATOR)
        evo_args = [funded.serialize().hex(), shares, f"127.0.0.1:{p2p_port(13)}", node.bls("generate")["public"], node.getnewaddress(),
                    0, 30, 50 * COIN, "%040x" % 13, [f"127.0.0.1:{p2p_port(14)}"], [f"127.0.0.1:{p2p_port(15)}"]]
        prepared = node.protx("shared_register_prepare_evo", *evo_args, {"operator": evo_key.seed})
        assert_equal([key["keyId"] for key in prepared["terms"]["pqKeys"]], [evo_key.key_id_hex])
        assert_raises_rpc_error(-8, "and no other", node.protx, "shared_register_prepare_evo", *evo_args,
                                {"owner": PqKey(node, ROLE_OWNER).seed})

        self.log.info("From the selection height a shared registration needs its operator's lattice key and nothing more")
        status = node.protx("pq_status")
        selection_height, deadline_height = status["selectionHeight"], status["deadlineHeight"]
        self.mine(selection_height - 4 - node.getblockcount())
        # A base for a UTXO snapshot whose next quorum cycle, with members from a block at or below
        # the base, begins at or after the selection height
        base = node.getblockcount()
        next_cycle = base - base % 24 + 24
        assert next_cycle - 8 <= base < selection_height - 1 and selection_height <= next_cycle
        dump = node.dumptxoutset("before_selection.dat")
        too_late = register(9, 0.0009)
        too_late_bls24_alone = register(19, 0.0017, {"operatorBls24": PqKey(node, ROLE_BLS24_OPERATOR).seed})
        self.mine(selection_height - 1 - node.getblockcount())
        assert_raises_rpc_error(-8, "registered with its operator's lattice key", register, 12, 0.0015)
        # (the BLS24-509 key is not part of the full set)
        assert_raises_rpc_error(-8, "registered with its operator's lattice key", register, 12, 0.0015,
                                {"operatorBls24": PqKey(node, ROLE_BLS24_OPERATOR).seed})
        assert_raises_rpc_error(-8, "and no other", register, 12, 0.0015, {"owner": PqKey(node, ROLE_OWNER).seed})
        assert_raises_rpc_error(-26, "bad-protx-pq-keys-required", node.sendrawtransaction, too_late)
        assert_equal(node.submitblock(block_with(node, too_late)), "bad-protx-pq-keys-required")
        assert_raises_rpc_error(-26, "bad-protx-pq-keys-required", node.sendrawtransaction, too_late_bls24_alone)
        at_selection = node.sendrawtransaction(register(10, 0.0011, {"operator": PqKey(node, ROLE_OPERATOR).seed}))
        self.mine()
        assert_equal(node.getblockcount(), selection_height)
        self.log.info("... and one without it is selected for no new quorum, and banned at the deadline")
        flags = {name: node.protx("info", tx)["state"].get("pq", {}).get("quorumExcluded", False)
                 for name, tx in (("first", pro_tx_hash), ("with", with_key), ("without", without_key), ("late", at_selection))}
        assert_equal(flags, {"first": False, "with": False, "without": True, "late": False})
        fee_address = self.fee_address()
        first_ban = node.protx("info", pro_tx_hash)["state"]["PoSeBanHeight"]
        self.mine(deadline_height - 1 - node.getblockcount())
        # (a key that the deadline block itself brings comes after the ban)
        node.protx("pq_register_operator", key_at_deadline, late_bls["secret"], PqKey(node, ROLE_OPERATOR).seed, fee_address, True)
        self.mine()
        assert_equal(node.getblockcount(), deadline_height)
        masternodes = (pro_tx_hash, with_key, without_key, at_selection, key_at_deadline)
        # (the first was banned when its share owners changed its operator, and stays as it was)
        expected_bans = [first_ban, -1, deadline_height, -1, deadline_height]
        assert_equal([node.protx("info", tx)["state"]["PoSeBanHeight"] for tx in masternodes], expected_bans)
        assert "operatorKeyId" in node.protx("info", key_at_deadline)["state"]["pq"]

        self.log.info("Blocks disconnected across the two heights take the ban and the flag with them, and bring them back")
        # (node1 has all of them first: node0 serves no block that is off its chain)
        self.sync_blocks()
        selection_block = node.getblockhash(selection_height)
        node.invalidateblock(selection_block)
        assert_equal(node.getblockcount(), selection_height - 1)
        state = node.protx("info", without_key)["state"]
        assert_equal((state["PoSeBanHeight"], state.get("pq", {}).get("quorumExcluded", False)), (-1, False))
        node.reconsiderblock(selection_block)
        assert_equal(node.getblockcount(), deadline_height)
        assert_equal([node.protx("info", tx)["state"]["PoSeBanHeight"] for tx in masternodes], expected_bans)

        self.connect_nodes(0, 1)
        self.sync_blocks()
        for tx in masternodes:
            assert_equal(self.nodes[1].protx("info", tx)["state"], node.protx("info", tx)["state"])

        self.log.info("A node that starts from the snapshot below the selection height comes to the same masternodes")
        pin = (f"-assumeutxodata={dump['base_height']}:{dump['txoutset_hash']}:{dump['evo']['hash']}:{dump['nchaintx']}:"
               f"{dump['base_hash']}")
        initialize_datadir(self.options.tmpdir, 2, self.chain, self.disable_autoconnect)
        self.add_nodes(1, extra_args=[self.extra_args[0] + [pin]])
        self.start_node(2)
        importer = self.nodes[2]
        importer.setmocktime(self.mocktime)
        for height in range(1, node.getblockcount() + 1):
            importer.submitheader(node.getblockheader(node.getblockhash(height), False))
        importer.loadtxoutset(str(node.chain_path / "before_selection.dat"))
        self.connect_nodes(2, 0)
        self.wait_until(lambda: importer.getbestblockhash() == node.getbestblockhash(), timeout=120)
        for tx in masternodes:
            assert_equal(importer.protx("info", tx)["state"], node.protx("info", tx)["state"])


if __name__ == '__main__':
    PqmnSharedTest().main()
