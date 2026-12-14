#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lattice (ML-DSA) masternode keys and the predefined withdrawal address: what a test needs to build
provider transactions itself. Keys and signatures come from the node (protx pq_keygen,
protx pq_sign); everything that is hashed is hashed here, and the node's message is held
against it, so that a test checks the node against the specification and not against itself."""


from base64 import b64decode
from decimal import Decimal
from hashlib import sha256

from .address import address_to_scriptpubkey
from .blocktools import create_block, create_coinbase
from .messages import COIN, CBlock, CCbTx, CProRegTx, CTxOut, from_hex, hash256, ser_string, tx_from_hex
from .script import OP_TRUE, CScript, hash160
from .util import p2p_port

ROLE_OWNER = 1
ROLE_VOTING = 2
ROLE_OPERATOR = 3
ROLE_BLS24_OPERATOR = 4
ROLE_NAMES = {ROLE_OWNER: "owner", ROLE_VOTING: "voting", ROLE_OPERATOR: "operator", ROLE_BLS24_OPERATOR: "operatorBls24"}
# algorithm id, public key size, signature (proof of possession) size
ROLE_PARAMS = {ROLE_OWNER: (1, 1952, 3309), ROLE_VOTING: (1, 1952, 3309), ROLE_OPERATOR: (1, 1952, 3309),
               ROLE_BLS24_OPERATOR: (5, 256, 64)}

ANCHOR_PROTX = 1
ANCHOR_REGISTRATION = 2

AUTH_ECDSA_OWNER = 1
AUTH_PQ_OWNER = 2
AUTH_OPERATOR = 3

LOCK_NONE = 0
LOCK_SET = 1
LOCK_UNKNOWN = 2  # there is no operation that removes an address

TX_TYPE_PROREG = 1
TX_TYPE_PROUPSERV = 2
TX_TYPE_PROUPREG = 3
TX_TYPE_PROUPREV = 4
TX_TYPE_PROUPPQ = 19

# The genesis block of regtest, as the hash is serialized
REGTEST_CHAIN_ID = bytes.fromhex("000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e")[::-1]


def pqai_args(height):
    """Options that activate pqai, and with it the post-quantum masternode rules, at `height` (a
    multiple of 10, 30 or more) by miners' version bits, without masternodes' EHF signal"""
    return f"-vbparams=pqai:0:999999999999:{height}:10:8:6:5:0"


def hash_to_bytes(hex_hash):
    """An RPC hash (displayed byte order) as it is serialized"""
    return bytes.fromhex(hex_hash)[::-1]


def key_id(role, pubkey):
    """SHA256d(algorithm id || CompactSize(len) || key), as serialized"""
    return hash256(bytes([ROLE_PARAMS[role][0]]) + ser_string(pubkey))


def _tagged(purpose, chain_id, role, body):
    return hash256(ser_string(purpose.encode()) + chain_id + bytes([role]) + body)


def pop_message(chain_id, role, anchor_type, anchor, kid):
    return _tagged("DashPQMN/pop/v1", chain_id, role, bytes([anchor_type]) + anchor + kid)


def protx_message(chain_id, role, tx_type, pro_tx_hash, sig_hash):
    return _tagged("DashPQMN/protx/v1", chain_id, role, tx_type.to_bytes(2, "little") + pro_tx_hash + sig_hash)


def vote_message(chain_id, role, pro_tx_hash, vote_sig_hash):
    return _tagged("DashPQMN/vote/v1", chain_id, role, pro_tx_hash + vote_sig_hash)


def gobject_message(chain_id, pro_tx_hash, object_sig_hash):
    return _tagged("DashPQMN/gobject/v1", chain_id, ROLE_OPERATOR, pro_tx_hash + object_sig_hash)


def mnauth_message(chain_id, pro_tx_hash, sign_hash):
    return _tagged("DashPQMN/mnauth/v1", chain_id, ROLE_OPERATOR, pro_tx_hash + sign_hash)


def mnauth_required_height(operator_key_height, grace_blocks):
    """The height from which a masternode's peers ask for its operator lattice key"""
    return operator_key_height + grace_blocks


def registration_anchor(key_id_owner, bls_operator_key, key_id_voting):
    return hash256(key_id_owner + bls_operator_key + key_id_voting)


def consent_message(address, pro_tx_hash, collateral_txid, collateral_vout, chain="regtest"):
    """The text the key of a collateral signs to consent to `address` as its masternode's withdrawal address"""
    return (f"{address} is the withdrawal address of Dash masternode {pro_tx_hash} "
            f"(collateral {collateral_txid}:{collateral_vout}, chain {chain})")


class NoClockJumpInFlight:
    """For a test class, in front of its framework class.

    These tests hand a node blocks that it refuses. A peer that is told of such a block while
    it is still busy with the block before it asks for the whole block, and the node, which has
    found the block invalid by then, never sends it. In real time the peer waits out the
    download timeout, disconnects and connects again. Here the clock jumps by ten minutes at a
    time, the timeout has passed at once, and the next sync finds a node without a peer.

    So before the clock jumps by a minute or more, a download that is still in flight is given a
    moment to arrive, and a peer that still waits then is connected anew, which is what the
    timeout would have done."""

    def bump_mocktime(self, t, *args, **kwargs):
        if t >= 60:
            self.no_block_in_flight()
        super().bump_mocktime(t, *args, **kwargs)

    def no_block_in_flight(self):
        def waiting():
            return [(index, peer) for index, n in enumerate(self.nodes) if n.running and n.rpc_connected
                    for peer in n.getpeerinfo() if peer.get("inflight")]

        if not waiting():
            return
        self.wait_until(lambda: not waiting(), timeout=2, do_assert=False)
        for index, peer in waiting():
            # (a node of the framework names itself in what it says of its version, whichever
            # of the two connected to the other)
            other = next((j for j in range(len(self.nodes)) if f"(testnode{j})" in peer["subver"]), None)
            if other is not None:
                self.disconnect_nodes(index, other)
                self.connect_nodes(index, other)


class PqKey:
    """A lattice masternode key made by a node from a seed"""

    def __init__(self, node, role, seed=None):
        ret = node.protx("pq_keygen", ROLE_NAMES[role], seed or "")
        self.role = role
        self.seed = seed or ret["seed"]
        self.pubkey = bytes.fromhex(ret["publicKey"])
        self.key_id = key_id(role, self.pubkey)
        self.chain_id = REGTEST_CHAIN_ID
        assert self.key_id == hash_to_bytes(ret["keyId"])
        assert len(self.pubkey) == ROLE_PARAMS[role][1]

    @property
    def key_id_hex(self):
        return self.key_id[::-1].hex()

    def sign(self, node, purpose, fields, expected):
        """The signature over the message the node makes from `fields`, which must be
        `expected`: the message as this module computes it"""
        result = node.protx("pq_sign", ROLE_NAMES[self.role], self.seed, purpose, fields)
        assert result["message"] == expected.hex(), (purpose, fields, result)
        assert result["keyId"] == self.key_id_hex
        sig = bytes.fromhex(result["signature"])
        assert len(sig) == ROLE_PARAMS[self.role][2]
        return sig

    def sign_protx(self, node, tx_type, pro_tx_hash, sig_hash):
        """`pro_tx_hash` and `sig_hash` as they are serialized"""
        return self.sign(node, "protx", {"txType": tx_type, "proTxHash": pro_tx_hash[::-1].hex(), "sigHash": sig_hash[::-1].hex()},
                         protx_message(self.chain_id, self.role, tx_type, pro_tx_hash, sig_hash))

    def sign_vote(self, node, pro_tx_hash, vote_sig_hash):
        return self.sign(node, "vote", {"proTxHash": pro_tx_hash[::-1].hex(), "sigHash": vote_sig_hash[::-1].hex()},
                         vote_message(self.chain_id, self.role, pro_tx_hash, vote_sig_hash))

    def entry(self, node, anchor_type, anchor):
        """role || key || proof of possession"""
        pop = self.sign(node, "pop", {"anchorType": anchor_type, "anchor": anchor[::-1].hex()},
                        pop_message(self.chain_id, self.role, anchor_type, anchor, self.key_id))
        return PqKeyEntry(self.role, self.pubkey, pop)


class PqKeyEntry:
    def __init__(self, role, pubkey, pop):
        self.role = role
        self.pubkey = pubkey
        self.pop = pop

    def serialize(self):
        return bytes([self.role]) + ser_string(self.pubkey) + ser_string(self.pop)

    def to_json(self):
        return {"publicKey": self.pubkey.hex(), "pop": self.pop.hex()}


def ser_pq_auth(pubkey=b"", sig=b""):
    return ser_string(pubkey) + ser_string(sig)


def inputs_hash(tx):
    return hash256(b"".join(txin.prevout.serialize() for txin in tx.vin))


class CProUpPqTx:
    """Payload of a ProUpPqTx (special transaction type 19)"""

    def __init__(self, pro_tx_hash, auth, keys=None, lock_op=LOCK_NONE, script_lock=b"", version=1):
        self.nVersion = version
        self.proTxHash = hash_to_bytes(pro_tx_hash)
        self.nAuth = auth
        self.keys = keys or []
        self.lockOp = lock_op
        self.scriptLock = script_lock
        self.collateralSig = b""  # with LOCK_SET: the consent of the collateral's key to the address
        self.inputsHash = b"\x00" * 32
        self.vchSig = b""
        self.pqAuthPubKey = b""
        self.pqAuthSig = b""

    def serialize_unsigned(self):
        r = self.nVersion.to_bytes(2, "little") + self.proTxHash + bytes([self.nAuth])
        r += bytes([len(self.keys)]) + b"".join(k.serialize() for k in self.keys)
        r += bytes([self.lockOp])
        if self.lockOp == LOCK_SET:
            r += ser_string(self.scriptLock) + ser_string(self.collateralSig)
        r += self.inputsHash
        return r

    def sig_hash(self):
        return hash256(self.serialize_unsigned())

    def serialize(self):
        return self.serialize_unsigned() + ser_string(self.vchSig) + ser_pq_auth(self.pqAuthPubKey, self.pqAuthSig)

    def sign_pq(self, node, key):
        """The lattice signature of `key` (owner or operator) over this payload"""
        self.pqAuthPubKey = key.pubkey
        self.pqAuthSig = key.sign_protx(node, TX_TYPE_PROUPPQ, self.proTxHash, self.sig_hash())


def take_coin(wallet, minconf=1):
    """A coin of the wallet that no transaction made here uses yet: transactions that are made
    and kept must not spend each other's inputs. `minconf`: for a transaction that must stay valid
    when blocks are taken back (a coinbase output must stay mature)"""
    coin = next(u for u in wallet.listunspent(minconf) if 1 < u["amount"] < 900 and u["spendable"])
    wallet.lockunspent(False, [{"txid": coin["txid"], "vout": coin["vout"]}])
    return coin


def make_special_tx(node, tx_type, payload_fn, fee=50000, utxo=None, extra_inputs=None, extra_outputs=None):
    """A special transaction funded by one wallet coin of the node. payload_fn(tx) returns the
    payload bytes once the inputs are known. Returns the signed transaction in hex."""
    if utxo is None:
        utxo = take_coin(node)
    inputs = [{"txid": utxo["txid"], "vout": utxo["vout"]}] + (extra_inputs or [])
    outputs = dict(extra_outputs or {})
    change = int(utxo["amount"] * 100000000) - fee
    outputs[node.getrawchangeaddress()] = change / 100000000
    tx = tx_from_hex(node.createrawtransaction(inputs, outputs))
    tx.nVersion = 3
    tx.nType = tx_type
    tx.vExtraPayload = payload_fn(tx)
    signed = node.signrawtransactionwithwallet(tx.serialize().hex())
    return signed["hex"]


def sig_hash_proregtx(payload, keys=None):
    """The signature hash of a registration built with messages.CProRegTx (whose serialization
    ends in an empty payload signature), with the lattice keys it registers"""
    data = payload.serialize()[:-1]
    if keys:
        data += bytes([len(keys)]) + b"".join(k.serialize() for k in keys)
    return hash256(data)


def ser_proregtx_pq_section(keys=None, move_auth_pubkey=b"", move_auth_sig=b""):
    """What follows the fields a registration always had"""
    keys = keys or []
    return bytes([len(keys)]) + b"".join(k.serialize() for k in keys) + ser_pq_auth(move_auth_pubkey, move_auth_sig)


class PqMasternode:
    """A regular masternode whose owner keeps its ECDSA keys in `wallet`, pays fees from
    `fee_address` there, and holds the key of the collateral outside of it, as on a hardware
    wallet: `collateral_wif` is all that an attacker who broke that key has.
    `bank` is a wallet with coins that belongs to nobody in particular."""

    def __init__(self, test, bank, wallet, port, pq_keys=None, owner_address=None, voting_address=None, bls=None):
        from .address import key_to_p2pkh
        from .key import ECKey
        from .wallet_util import bytes_to_wif
        self.test = test
        self.wallet = wallet
        key = ECKey()
        key.generate()
        self.collateral_address = key_to_p2pkh(key.get_pubkey().get_bytes())
        self.collateral_wif = bytes_to_wif(key.get_bytes())
        self.fee_address = wallet.getnewaddress()
        self.collateral_txid = bank.sendmany("", {self.collateral_address: 1000, self.fee_address: 5})
        test.bury_tx(test.nodes[0], self.collateral_txid)
        self.collateral_vout = next(o["n"] for o in wallet.getrawtransaction(self.collateral_txid, 1)["vout"] if o["value"] == 1000)
        self.owner_address = owner_address or wallet.getnewaddress()
        self.voting_address = voting_address or wallet.getnewaddress()
        self.payout_address = wallet.getnewaddress()
        self.bls = bls or wallet.bls("generate")
        self.service = f"127.0.0.1:{port}"
        self.pro_tx_hash = register_external(wallet, self.collateral_txid, self.collateral_vout, self.collateral_wif, self.service,
                                             self.owner_address, self.bls["public"], self.voting_address, self.payout_address,
                                             self.fee_address, pq_keys)
        test.bury_tx(test.nodes[0], self.pro_tx_hash)

    # With `fee_address` the transaction is not sent and is paid for from there, so that it
    # stays valid while the masternode's other transactions spend its fee coin

    def sign_consent(self, address):
        """The holder of the collateral's key, which is not in the wallet, consents to `address`
        as this masternode's withdrawal address: it signs the text that begins with the address"""
        return self.wallet.signmessagewithprivkey(
            self.collateral_wif, consent_message(address, self.pro_tx_hash, self.collateral_txid, self.collateral_vout))

    def consent(self, address, owner_seed=""):
        """The same by the documented way: the node says what to sign, for a masternode whose
        lattice owner key, if it has one, the caller shows the seed of"""
        consent = self.wallet.protx("pq_withdrawal_consent", self.pro_tx_hash, address, owner_seed)
        message = consent_message(address, self.pro_tx_hash, self.collateral_txid, self.collateral_vout)
        assert consent == {"collateralAddress": self.collateral_address, "signMessage": message,
                           "signMessageSha256": sha256(message.encode()).hexdigest()}, consent
        return self.sign_consent(address)

    def pq_register(self, keys, owner_seed="", fee_address=None, lock_address="", consent=""):
        """Set lattice keys, signed by the ECDSA owner key in the wallet or by the lattice owner key.
        A withdrawal address comes with the `consent` of the collateral's key to it, which the
        caller signs (sign_consent): nothing here consents for it."""
        result = self.wallet.protx("pq_register", self.pro_tx_hash, keys, owner_seed, fee_address or self.fee_address,
                                   fee_address is None, lock_address, consent)
        self.warnings = result["warnings"]
        return result["txid" if fee_address is None else "hex"]

    def pq_register_operator(self, seed, fee_address=None, bls24_seed=""):
        """The operator's first lattice key, its BLS24-509 key or both, with its BLS key"""
        return self.wallet.protx("pq_register_operator", self.pro_tx_hash, self.bls["secret"], seed,
                                 fee_address or self.fee_address, fee_address is None, bls24_seed)

    def pq_set_withdrawal_address(self, owner_seed, withdrawal_address, consent, fee_address=None):
        return self.wallet.protx("pq_set_withdrawal_address", self.pro_tx_hash, owner_seed, withdrawal_address,
                                 fee_address or self.fee_address, fee_address is None, consent)

    def state(self, node):
        return node.protx("info", self.pro_tx_hash)["state"]

    def listed(self, node):
        return any(mn["proTxHash"] == self.pro_tx_hash for mn in node.protx("list", "registered", True))


    def until_address_binds(self, node):
        """Mine until the withdrawal address binds the next block"""
        effective = self.state(node)["pq"]["withdrawalAddressEffectiveHeight"]
        if node.getblockcount() < effective - 1:
            self.test.generate(node, effective - 1 - node.getblockcount())


def height_of(node, txid):
    return node.getblock(node.getrawtransaction(txid, 1)["blockhash"])["height"]


def without_heights(pq_state):
    return {name: value for name, value in pq_state.items() if name not in ("classicalAuthHeight", "operatorKeyHeight", "withdrawalAddressSetHeight",
                                                                    "withdrawalAddressEffectiveHeight")}


def register_external(wallet, collateral_txid, collateral_vout, collateral_wif, service, owner_address, operator_pubkey,
                      voting_address, payout_address, fee_address, pq_keys=None):
    """A registration on a collateral that exists: its key signs the message of the registration"""
    prepared = wallet.protx("register_prepare", collateral_txid, collateral_vout, [service], owner_address, operator_pubkey,
                            voting_address, 0, payout_address, fee_address, pq_keys or {})
    signature = wallet.signmessagewithprivkey(collateral_wif, prepared["signMessage"])
    return wallet.protx("register_submit", prepared["tx"], signature)


def setup_wallets(test, node):
    """(bank, owner): the wallet the node's coins are in, and a new one for a masternode owner"""
    node.createwallet(wallet_name="owner", descriptors=test.options.descriptors)
    return node.get_wallet_rpc(test.default_wallet_name), node.get_wallet_rpc("owner")


def fund_fee_addresses(test, bank, wallet, count):
    """Addresses of `wallet` with one coin each, for transactions that are made and kept"""
    addresses = [wallet.getnewaddress() for _ in range(count)]
    test.bury_tx(test.nodes[0], bank.sendmany("", {address: 1 for address in addresses}))
    return addresses


PQ_AUTH_SIZE = {role: 3 + params[1] + 3 + params[2] for role, params in ROLE_PARAMS.items() if role != ROLE_BLS24_OPERATOR}


def rewrite_payload(wallet, raw_tx, rewrite):
    """The transaction with rewrite(payload) for its payload, signed again by the wallet"""
    tx = tx_from_hex(raw_tx)
    tx.vExtraPayload = rewrite(tx.vExtraPayload)
    for txin in tx.vin:
        txin.scriptSig = b""
    signed = wallet.signrawtransactionwithwallet(tx.serialize().hex())
    assert signed["complete"]
    return signed["hex"]


def flip_last_byte(payload):
    return payload[:-1] + bytes([payload[-1] ^ 1])


def block_with(node, *raw_txs, time_offset=0, parent=None, change_commitment=None):
    """A block on the tip, or on `parent` (a block hash) where it has the tip's list, with the
    transactions in it, as a miner who ignores the rules makes it. `change_commitment` may alter
    each of the template's quorum commitment transactions in place."""
    bt = node.getblocktemplate()
    coinbase = create_coinbase(bt["height"])
    coinbase.vout = []
    mn_total = 0
    for payee in bt["masternode"]:
        coinbase.vout.append(CTxOut(payee["amount"], CScript(bytes.fromhex(payee["script"]))))
        mn_total += payee["amount"]
    miner_script = address_to_scriptpubkey(node.get_deterministic_priv_key().address)
    coinbase.vout.append(CTxOut(bt["coinbasevalue"] - mn_total, miner_script))
    coinbase.nVersion = 3
    coinbase.nType = 5
    coinbase.vExtraPayload = bytes.fromhex(bt["coinbase_payload"])
    coinbase.rehash()
    block = create_block(int(parent or bt["previousblockhash"], 16), coinbase, ntime=bt["curtime"] + time_offset, version=bt["version"])
    for tx_obj in bt["transactions"]:
        tx = tx_from_hex(tx_obj["data"])
        if tx.nType == 6:
            if change_commitment:
                change_commitment(tx)
            block.vtx.append(tx)
    block.vtx.extend(tx_from_hex(raw_tx) for raw_tx in raw_txs)
    cbtx = from_hex(CCbTx(), bt["coinbase_payload"])
    if cbtx.nVersion >= 5:
        cbtx.blockSizeCounted = sum(len(tx.serialize()) for tx in block.vtx[1:])
        cbtx.merkleRootWitnesses = block.calc_witness_merkle_root()
        block.vtx[0].vExtraPayload = cbtx.serialize()
        block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    block.solve()
    return block.serialize().hex()


def assert_rejected(node, raw_tx, reason):
    """By the mempool and in a block"""
    from .util import assert_equal, assert_raises_rpc_error
    assert_raises_rpc_error(-26, reason, node.sendrawtransaction, raw_tx)
    assert_equal(node.submitblock(block_with(node, raw_tx)), reason)


def spend_collaterals(wallet, masternodes, outputs, fee_input=True, fee_minconf=1):
    """A transaction that spends the collaterals of the masternodes, signed with their keys
    and, for the coin that pays the fee, by `wallet`"""
    inputs = [{"txid": mn.collateral_txid, "vout": mn.collateral_vout} for mn in masternodes]
    outputs = dict(outputs)
    if fee_input:
        coin = take_coin(wallet, fee_minconf)
        inputs.append({"txid": coin["txid"], "vout": coin["vout"]})
        spent = sum(Decimal(str(amount)) for amount in outputs.values())
        outputs[wallet.getrawchangeaddress()] = 1000 * len(masternodes) + coin["amount"] - spent - Decimal("0.001")
    raw = wallet.createrawtransaction(inputs, outputs)
    raw = wallet.signrawtransactionwithkey(raw, [mn.collateral_wif for mn in masternodes])["hex"]
    if fee_input:
        signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        raw = signed["hex"]
    return raw


def owner_update_raw(node, wallet, mn, owner_key, keys=None, lock_address=None, fee=0, consent="", lock_op=None):
    """A ProUpPqTx of a masternode's lattice owner key, made here and paid for by a coin of
    `wallet`. Without a fee it can be put into a block built on a template as it is.
    `consent`: of the collateral's key to `lock_address` (PqMasternode.sign_consent)."""
    if lock_address is not None:
        payload = CProUpPqTx(mn.pro_tx_hash, AUTH_PQ_OWNER, keys, LOCK_SET, address_to_scriptpubkey(lock_address))
        payload.collateralSig = b64decode(consent)
    else:
        payload = CProUpPqTx(mn.pro_tx_hash, AUTH_PQ_OWNER, keys, LOCK_NONE if lock_op is None else lock_op)

    def signed_payload(tx):
        payload.inputsHash = inputs_hash(tx)
        payload.sign_pq(node, owner_key)
        return payload.serialize()

    return make_special_tx(wallet, TX_TYPE_PROUPPQ, signed_payload, fee=fee)


def registration_with_keys(node, bank, keys):
    """A registration with its own collateral and a section of lattice keys `keys` (none: no
    section), made here and signed by `bank`"""
    coins = []
    while sum(c["amount"] for c in coins) < 1001:
        coins.append(take_coin(bank))
    tx = tx_from_hex(bank.createrawtransaction([{"txid": c["txid"], "vout": c["vout"]} for c in coins],
                                               {bank.getnewaddress(): 1000}))
    tx.vout.append(CTxOut(int(sum(c["amount"] for c in coins) * COIN) - 1000 * COIN - 100000,
                          address_to_scriptpubkey(bank.getrawchangeaddress())))
    payload = CProRegTx(collateralIndex=0, port=22000 + len(keys),
                        keyIDOwner=hash160(bytes.fromhex(bank.getaddressinfo(bank.getnewaddress())["pubkey"])),
                        pubKeyOperator=bytes.fromhex(bank.bls("generate")["public"]),
                        keyIDVoting=hash160(bytes.fromhex(bank.getaddressinfo(bank.getnewaddress())["pubkey"])),
                        scriptPayout=address_to_scriptpubkey(bank.getnewaddress()))
    payload.set_inputs_hash(tx)
    anchor = registration_anchor(payload.keyIDOwner, payload.pubKeyOperator, payload.keyIDVoting)
    tx.nVersion = 3
    tx.nType = TX_TYPE_PROREG
    tx.vExtraPayload = payload.serialize()
    if keys:
        tx.vExtraPayload += ser_proregtx_pq_section([key.entry(node, ANCHOR_REGISTRATION, anchor) for key in keys])
    signed = bank.signrawtransactionwithwallet(tx.serialize().hex())
    assert signed["complete"]
    return signed["hex"]


def reconnect_all(test):
    """Closes every connection and connects the nodes to each other again: a connection made
    once a masternode's operator lattice key is mined authenticates with it from the start."""
    for n in test.nodes:
        n.setnetworkactive(False)
    for n in test.nodes:
        test.wait_until(lambda n=n: n.getconnectioncount() == 0)
        n.setnetworkactive(True)

    # Masternodes connect to each other by themselves as well, and a second connection between
    # two of them is dropped once both authenticate: each pair is connected once, either way
    def connected(a, b):
        return any(peer["addr"].endswith(f":{p2p_port(b)}") and peer["version"] != 0
                   for peer in test.nodes[a].getpeerinfo())
    pairs = [(i, j) for i in range(1, len(test.nodes)) for j in range(i)]
    for i, j in pairs:
        if not (connected(i, j) or connected(j, i)):
            test.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
    test.wait_until(lambda: all(connected(i, j) or connected(j, i) for i, j in pairs))


def rival_of_tip(node):
    """A block with the tip's parent and transactions, and another coinbase: it has the same list"""
    block = from_hex(CBlock(), node.getblock(node.getbestblockhash(), 0))
    block.vtx[0].vin[0].scriptSig += bytes([OP_TRUE])
    block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    block.solve()
    return block
