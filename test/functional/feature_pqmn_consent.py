#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Where a collateral may be paid is restricted with the consent of the key that controls the
coins, to an address its holder has read: every transaction that sets a withdrawal address
carries a message signature of the collateral's key over a text that begins with that address
and names the masternode, its collateral and the chain.

Somebody who holds only the masternode's ECDSA owner key (a hosting service, malware on the
wallet that keeps it) can give the masternode a lattice owner key of his, as he could change
its payout address. He gets no address of his with it: a consent the holder signs sends the
coins nowhere but where the holder read that they would go, the node tells a holder who asks
for the text that somebody else's key is on the masternode, and a wallet signs no consent by
itself for a lattice owner key it was handed as a public key."""

from base64 import b64decode, b64encode
from types import SimpleNamespace

from test_framework.descriptors import descsum_create
from test_framework.messages import tx_from_hex
from test_framework.pqmn import (
    pqai_args,
    ANCHOR_PROTX,
    LOCK_UNKNOWN,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    assert_rejected,
    block_with,
    consent_message,
    hash_to_bytes,
    owner_update_raw,
    register_external,
    setup_wallets,
    spend_collaterals,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130
NO_CONSENT = "bad-protx-pq-withdrawal-consent"


SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def other_encodings(consent):
    """Four of the 63 other encodings of a message signature under which the key is recovered
    from it: two other header bytes, the negative of S, and that with another header byte"""
    sig = b64decode(consent)
    header, s = sig[0], int.from_bytes(sig[33:], "big")
    assert 27 <= header <= 34 and s <= SECP256K1_ORDER // 2
    high_s = bytes([27 + (((header - 27) & 7) ^ 1)]) + sig[1:33] + (SECP256K1_ORDER - s).to_bytes(32, "big")
    return [b64encode(e).decode() for e in (bytes([header + 8]) + sig[1:], bytes([header - 24]) + sig[1:],
                                            high_s, bytes([high_s[0] + 8]) + high_s[1:])]


class PqmnConsentTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[pqai_args(PQMN_HEIGHT)]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def mine(self, raw_tx):
        """A transaction that pays no fee, in a block of its own"""
        assert_equal(self.nodes[0].submitblock(block_with(self.nodes[0], raw_tx)), None)
        self.sync_blocks()

    def replacement(self, mn):
        """A registration on the collateral of `mn`, signed with its key"""
        bank = self.bank
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1))
        return (bank, mn.collateral_txid, mn.collateral_vout, mn.collateral_wif, mn.service, bank.getnewaddress(),
                bank.bls("generate")["public"], bank.getnewaddress(), bank.getnewaddress(), fee_address)

    def run_test(self):
        node = self.nodes[0]
        self.bank, wallet = setup_wallets(self, node)
        bank = self.bank
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        assert node.getdeploymentinfo()["deployments"]["pqai"]["active"]

        def set_raw(mn, owner_key, address, consent, fee=100000, keys=None):
            return owner_update_raw(node, bank, mn, owner_key, keys=keys, lock_address=address, fee=fee, consent=consent)

        self.log.info("The holder of the ECDSA owner key alone: the wallet has that key and not the collateral's")
        hostage, replaced, consented = (PqMasternode(self, bank, wallet, 21001 + i) for i in range(3))
        taker_key = PqKey(node, ROLE_OWNER)
        taker_address = wallet.getnewaddress()
        holder_address = bank.getnewaddress()
        self.log.info("... gets no withdrawal address of his into the bootstrap")
        assert_raises_rpc_error(-8, "which this wallet does not have", hostage.pq_register, {"owner": taker_key.seed}, lock_address=taker_address)
        own_signature = wallet.signmessage(hostage.owner_address, wallet.protx("pq_withdrawal_consent", hostage.pro_tx_hash,
                                                                              taker_address)["signMessage"])
        assert_raises_rpc_error(-8, "collateralSig is not a signature of the key of", hostage.pq_register,
                                {"owner": taker_key.seed}, lock_address=taker_address, consent=own_signature)
        self.log.info("... can give the masternode a lattice owner key of his, as he could change its payout address")
        for mn in (hostage, replaced, consented):
            self.bury(mn.pq_register({"owner": taker_key.seed}))
            assert_equal(mn.state(node)["pq"]["ownerKeyId"], taker_key.key_id_hex)
            assert "no predefined withdrawal address" in " ".join(mn.warnings)
        self.log.info("... and with that key gets no address either: not without a consent, not with one he signs himself")
        assert_raises_rpc_error(-8, "which this wallet does not have", hostage.pq_set_withdrawal_address, taker_key.seed, taker_address, "")
        assert_rejected(node, owner_update_raw(node, bank, hostage, taker_key, lock_address=taker_address, fee=100000), NO_CONSENT)
        assert_rejected(node, set_raw(hostage, taker_key, taker_address, own_signature), NO_CONSENT)

        self.log.info("The holder of the collateral, who goes by the documented way, is told whose key the masternode has, and since when")
        taken_at = hostage.state(node)["pq"]["classicalAuthHeight"]
        for words in (f"has the lattice owner key {taker_key.key_id_hex}, and its seed was not given",
                      f"block {taken_at} is the last in which an elliptic curve key decided",
                      "do not consent to a withdrawal address for it",
                      "Register the masternode anew on its collateral"):
            assert_raises_rpc_error(-8, words, wallet.protx, "pq_withdrawal_consent", hostage.pro_tx_hash, holder_address)
        own_key = PqKey(node, ROLE_OWNER)
        assert_raises_rpc_error(-8, f"has the lattice owner key {taker_key.key_id_hex}, and the seed given is another key's",
                                wallet.protx, "pq_withdrawal_consent", hostage.pro_tx_hash, holder_address, own_key.seed)
        self.log.info("... and the same when it tries to register a key of its own, before it is asked for any consent")
        assert_raises_rpc_error(-8, f"has the lattice owner key {taker_key.key_id_hex}, and its seed was not given", hostage.pq_register,
                                {"owner": own_key.seed}, lock_address=holder_address, consent=hostage.sign_consent(holder_address))

        self.log.info("A consent the holder did sign sends the coins nowhere but to the address it read")
        holder_consent = consented.sign_consent(holder_address)
        assert_raises_rpc_error(-8, "collateralSig is not a signature of the key of", consented.pq_set_withdrawal_address,
                                taker_key.seed, taker_address, holder_consent)
        assert_rejected(node, set_raw(consented, taker_key, taker_address, holder_consent), NO_CONSENT)
        self.bury(consented.pq_set_withdrawal_address(taker_key.seed, holder_address, holder_consent))
        assert_equal(consented.state(node)["pq"]["withdrawalAddress"], holder_address)
        consented.until_address_binds(node)
        assert_rejected(node, spend_collaterals(bank, [consented], {taker_address: 1000}), "bad-collateral-withdrawal-address")
        txid = node.sendrawtransaction(spend_collaterals(bank, [consented], {holder_address: 1000}))
        self.bury(txid)
        assert not consented.listed(node)

        self.log.info("Without a consent the holder takes its coins back ...")
        txid = node.sendrawtransaction(spend_collaterals(bank, [hostage], {holder_address: 1000}))
        self.bury(txid)
        assert not hostage.listed(node)
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["address"], holder_address)
        self.log.info("... or replaces the registration with the collateral's key, as it always could")
        new_pro_tx_hash = register_external(*self.replacement(replaced))
        self.bury(new_pro_tx_hash)
        assert not replaced.listed(node)
        assert_equal(node.protx("info", new_pro_tx_hash)["collateralHash"], replaced.collateral_txid)
        assert "pq" not in node.protx("info", new_pro_tx_hash)["state"]

        self.log.info("A wallet with the owner key and the collateral's key signs a consent by itself only for a lattice owner key "
                      "whose seed it is given")
        both = PqMasternode(self, bank, wallet, 21004)
        if self.options.descriptors:
            wallet.importdescriptors([{"desc": descsum_create(f"pkh({both.collateral_wif})"), "timestamp": "now"}])
        else:
            wallet.importprivkey(both.collateral_wif, "", False)
        a1, a2, a3 = (wallet.getnewaddress() for _ in range(3))
        handed = node.protx("pq_pop", "owner", taker_key.seed, both.pro_tx_hash)
        handed_key = {"owner": {"publicKey": handed["publicKey"], "pop": handed["pop"]}}
        assert_raises_rpc_error(-8, "does not sign it by itself for a lattice owner key that was given as a public key",
                                both.pq_register, handed_key, lock_address=taker_address)
        assert "pq" not in both.state(node)
        both_key = PqKey(node, ROLE_OWNER)
        self.bury(both.pq_register({"owner": both_key.seed}, lock_address=a2))
        assert_equal(both.state(node)["pq"]["withdrawalAddress"], a2)
        self.log.info("... and for a key of somebody else's when its holder gives the consent, to the address in it")
        other_hands = PqMasternode(self, bank, wallet, 21005)
        self.bury(other_hands.pq_register({"owner": {"publicKey": handed["publicKey"], "pop": node.protx(
            "pq_pop", "owner", taker_key.seed, other_hands.pro_tx_hash)["pop"]}}, lock_address=a2, consent=other_hands.sign_consent(a2)))
        assert_equal(other_hands.state(node)["pq"]["withdrawalAddress"], a2)

        self.log.info("A consent is the collateral key's, for this masternode, these coins, this chain and this address")
        mn = PqMasternode(self, bank, wallet, 21006)
        other = PqMasternode(self, bank, wallet, 21007)
        owner_key = PqKey(node, ROLE_OWNER)
        self.bury(mn.pq_register({"owner": owner_key.seed}))
        self.bury(other.pq_register({"owner": owner_key.seed}))

        def sign(wif, address=a1, pro_tx_hash=mn.pro_tx_hash, txid=mn.collateral_txid, vout=mn.collateral_vout, chain="regtest"):
            return bank.signmessagewithprivkey(wif, consent_message(address, pro_tx_hash, txid, vout, chain))

        consent = sign(mn.collateral_wif)
        assert_equal(consent, mn.consent(a1, owner_key.seed))
        assert_equal(len(b64decode(consent)), 65)
        message = consent_message(a1, mn.pro_tx_hash, mn.collateral_txid, mn.collateral_vout)
        assert message.startswith(a1 + " ") and len(message) <= 255
        for name, bad in (
            ("by the key of another collateral", sign(other.collateral_wif)),
            ("for another address", sign(mn.collateral_wif, address=a2)),
            ("for another masternode", sign(mn.collateral_wif, pro_tx_hash=other.pro_tx_hash)),
            ("for other coins", sign(mn.collateral_wif, txid=other.collateral_txid, vout=other.collateral_vout)),
            ("for another output of the transaction", sign(mn.collateral_wif, vout=mn.collateral_vout ^ 1)),
            ("for another chain", sign(mn.collateral_wif, chain="main")),
            ("of another masternode, whole", other.sign_consent(a1)),
        ):
            self.log.info(f"   {name}")
            assert_rejected(node, set_raw(mn, owner_key, a1, bad), NO_CONSENT)
            assert_equal(node.submitblock(block_with(node, set_raw(mn, owner_key, a1, bad, fee=0))), NO_CONSENT)
        self.log.info("   none")
        assert_rejected(node, set_raw(mn, owner_key, a1, ""), NO_CONSENT)
        self.mine(set_raw(mn, owner_key, a1, consent, fee=0))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a1)
        assert_equal(self.nodes[1].protx("info", mn.pro_tx_hash)["state"], mn.state(node))

        self.log.info("From then on the collateral's key alone decides nothing: replacement at once, and spends elsewhere "
                      "from K blocks after the address was set")
        assert_raises_rpc_error(None, "bad-protx-pq-owned", register_external, *self.replacement(mn))
        mn.until_address_binds(node)
        assert_rejected(node, spend_collaterals(bank, [mn], {holder_address: 1000}), "bad-collateral-withdrawal-address")

        self.log.info("... and neither does the lattice owner key: another address needs the collateral key's consent to it")
        assert_raises_rpc_error(-8, "which this wallet does not have", mn.pq_set_withdrawal_address, owner_key.seed, a2, "")
        for bad in ("", consent):
            assert_rejected(node, set_raw(mn, owner_key, a2, bad), NO_CONSENT)
            assert_equal(node.submitblock(block_with(node, set_raw(mn, owner_key, a2, bad, fee=0))), NO_CONSENT)
        self.log.info("... in the one encoding its signature has: the others that recover the key are refused, and the wallet "
                      "command brings a signature it is given into that one")
        a2_consent = mn.consent(a2, owner_key.seed)
        twins = other_encodings(a2_consent)
        for twin in twins:
            assert node.verifymessage(mn.collateral_address, twin, consent_message(a2, mn.pro_tx_hash, mn.collateral_txid,
                                                                                    mn.collateral_vout))
            assert_rejected(node, set_raw(mn, owner_key, a2, twin), NO_CONSENT)
            assert_equal(node.submitblock(block_with(node, set_raw(mn, owner_key, a2, twin, fee=0))), NO_CONSENT)
        by_wallet = mn.pq_set_withdrawal_address(owner_key.seed, a2, twins[-1], mn.fee_address)
        assert b64decode(a2_consent) in tx_from_hex(by_wallet).vExtraPayload
        assert_equal(node.testmempoolaccept([by_wallet])[0]["allowed"], True)
        self.mine(set_raw(mn, owner_key, a2, a2_consent, fee=0))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a2)
        self.log.info("... and nothing removes an address")
        assert_rejected(node, owner_update_raw(node, bank, mn, owner_key, fee=100000, lock_op=LOCK_UNKNOWN), "bad-protx-pq-withdrawal")
        assert_equal(node.submitblock(block_with(node, owner_update_raw(node, bank, mn, owner_key, lock_op=LOCK_UNKNOWN))),
                     "bad-protx-pq-withdrawal")

        self.log.info("A consent names no owner key: the next owner key keeps the address it finds, and sets one the holder consented to")
        new_owner_key = PqKey(node, ROLE_OWNER)
        self.bury(mn.pq_register({"owner": new_owner_key.seed}, owner_key.seed))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a2)
        assert_rejected(node, set_raw(mn, new_owner_key, a3, consent), NO_CONSENT)
        assert_rejected(node, set_raw(mn, owner_key, a1, consent), "bad-protx-pq-auth")
        self.mine(set_raw(mn, new_owner_key, a1, consent, fee=0))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a1)
        self.log.info("... and one transaction brings the next owner key and an address")
        third_key = PqKey(node, ROLE_OWNER)
        entry = third_key.entry(node, ANCHOR_PROTX, hash_to_bytes(mn.pro_tx_hash))
        assert_rejected(node, set_raw(mn, new_owner_key, a3, consent, keys=[entry]), NO_CONSENT)
        self.mine(set_raw(mn, new_owner_key, a3, mn.sign_consent(a3), fee=0, keys=[entry]))
        pq = mn.state(node)["pq"]
        assert_equal((pq["ownerKeyId"], pq["withdrawalAddress"]), (third_key.key_id_hex, a3))

        self.log.info("A collateral that is not at the address of one key gets no withdrawal address")
        multisig = bank.createmultisig(1, [bank.getaddressinfo(bank.getnewaddress())["pubkey"]])["address"]
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1001))
        p2sh_mn = bank.protx("register_fund", multisig, ["127.0.0.1:21008"], bank.getnewaddress(), bank.bls("generate")["public"],
                             bank.getnewaddress(), 0, bank.getnewaddress(), fee_address)
        self.bury(p2sh_mn)
        p2sh_key = PqKey(node, ROLE_OWNER)
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1))
        self.bury(bank.protx("pq_register", p2sh_mn, {"owner": p2sh_key.seed}, "", fee_address)["txid"])
        assert_raises_rpc_error(-8, "not at the address of one key", bank.protx, "pq_set_withdrawal_address", p2sh_mn, p2sh_key.seed, a1)
        assert_raises_rpc_error(-8, "not at the address of one key", bank.protx, "pq_withdrawal_consent", p2sh_mn, a1, p2sh_key.seed)
        p2sh = SimpleNamespace(pro_tx_hash=p2sh_mn, state=lambda n: n.protx("info", p2sh_mn)["state"])
        assert_rejected(node, set_raw(p2sh, p2sh_key, a1, consent), "bad-protx-pq-withdrawal-collateral")

        self.sync_blocks()
        assert_equal(self.nodes[1].getbestblockhash(), node.getbestblockhash())

        self.log.info("The text to sign comes from a node without a wallet as well")
        text = bank.protx("pq_withdrawal_consent", mn.pro_tx_hash, a1, third_key.seed)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-disablewallet"])
        assert_equal(self.nodes[1].protx("pq_withdrawal_consent", mn.pro_tx_hash, a1, third_key.seed), text)


if __name__ == '__main__':
    PqmnConsentTest().main()
