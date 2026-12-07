#!/usr/bin/env python3

# Copyright (c) 2023-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import struct
from io import BytesIO

from test_framework.messages import (
    COIN,
    CMnEhf,
    CTransaction,
    hash256,
    ser_string,
)

from test_framework.test_framework import (
    DashTestFramework,
)
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_bip9_details,
)
from test_framework.wallet_util import generate_keypair

class MnehfTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # testdummy and pqai start as NEVER_ACTIVE, run_test opens their signalling windows later
        extra_args = [["-vbparams=testdummy:-2:999999999999:0:4:4:4:5:1", "-persistmempool=0",
                       "-vbparams=pqai:-2:999999999999:0:4:4:4:5:1"]] * 2
        # One masternode is enough: the EHF signal only needs a recovered signature of any quorum
        self.set_dash_test_params(2, 1, extra_args=extra_args)
        # (it schedules pqai itself)
        self.allow_pqai = True
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def restart_all_nodes(self, params=None):
        for inode in range(self.num_nodes):
            self.log.info(f"Restart node {inode} with {self.extra_args[inode]}")
            if params is not None:
                self.extra_args[inode][0] = f"-vbparams=testdummy:{params[0]}:{params[1]}:0:4:4:4:5:1"
                self.log.info(f"Actual restart options: {self.extra_args[inode]}")

        self.restart_node(0)
        for mn in self.mninfo:
            index = mn.nodeIdx
            self.stop_node(index)
            self.start_masternode(mn)
        for i in range(1, self.num_nodes):
            self.connect_nodes(i, 0)


    def create_mnehf(self, versionBit, pubkey=None, quorumHash=None):
        # request ID = sha256("mnhf", versionBit)
        request_id_buf = ser_string(b"mnhf") + struct.pack("<Q", versionBit)
        request_id = hash256(request_id_buf)[::-1].hex()

        if quorumHash is None:
            quorumHash = self.mninfo[0].get_node(self).quorum("selectquorum", 100, request_id)["quorumHash"]
        mnehf_payload = CMnEhf(
            version = 1,
            versionBit = versionBit,
            quorumHash = int(quorumHash, 16),
            quorumSig = b'\00' * 96)

        mnehf_tx = CTransaction()
        mnehf_tx.vin = []
        mnehf_tx.vout = []
        mnehf_tx.nVersion = 3
        mnehf_tx.nType = 7 # mnehf signal
        mnehf_tx.vExtraPayload = mnehf_payload.serialize()

        mnehf_tx.calc_sha256()
        msgHash = format(mnehf_tx.sha256, '064x')

        self.log.info(f"Signing request_id: {request_id} msgHash: {msgHash} quorum: {quorumHash}")
        recsig = self.get_recovered_sig(request_id, msgHash)

        mnehf_payload.quorumSig = bytearray.fromhex(recsig["sig"])
        mnehf_tx.vExtraPayload = mnehf_payload.serialize()
        return mnehf_tx


    def set_sporks(self):
        spork_enabled = 0
        spork_disabled = 4070908800

        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", spork_enabled)
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", spork_disabled)
        self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", spork_disabled)
        self.wait_for_sporks_same()

    def check_fork(self, expected):
        status = get_bip9_details(self.nodes[0], 'testdummy')['status']
        self.log.info(f"height: {self.nodes[0].getblockcount()} status: {status}")
        assert_equal(status, expected)

    def ehf_signals_in_mempool(self, node, version_bit):
        return [txid for txid in node.getrawmempool()
                if node.getrawtransaction(txid, True).get('mnhfTx', {}).get('signal', {}).get('versionBit') == version_bit]

    def check_no_ehf_signing(self, reason):
        self.log.info(f"Check that masternodes do not sign testdummy {reason}")
        mn_node = self.mninfo[0].get_node(self)
        # Masternodes try to sign on every new tip, so an attempt is logged once the tip callbacks are done
        with mn_node.assert_debug_log(expected_msgs=[], unexpected_msgs=["bit=28 at height"]):
            self.generate(self.nodes[0], 2, sync_fun=self.sync_blocks)
            mn_node.syncwithvalidationinterfacequeue()
        assert_equal(self.ehf_signals_in_mempool(mn_node, 28), [])

    def test_no_signing_outside_window(self):
        node = self.nodes[0]
        self.check_no_ehf_signing("while it is NEVER_ACTIVE")

        self.restart_all_nodes(params=[0, 1])
        self.check_no_ehf_signing("after its timeout")

        start_time = self.mocktime + 600
        self.restart_all_nodes(params=[start_time, 999999999999])
        self.check_no_ehf_signing("before its start time")

        self.log.info("Check that masternodes sign testdummy once its start time is reached")
        self.bump_mocktime(600, update_schedulers=False)
        while node.getblockheader(node.getbestblockhash())['mediantime'] < start_time:
            self.generate(node, 1)
        mn_node = self.mninfo[0].get_node(self)
        self.wait_until(lambda: len(self.ehf_signals_in_mempool(mn_node, 28)) == 1)

    def send_tx(self, tx):
        return self.nodes[0].sendrawtransaction(hexstring=tx.serialize().hex(), maxfeerate=0)

    def run_test(self):
        node = self.nodes[0]

        self.set_sporks()
        self.log.info("Mine a quorum...")
        self.mine_quorum_single_member()
        self.test_no_signing_outside_window()
        self.check_fork('defined')

        _, pubkey = generate_keypair()
        ehf_tx = self.create_mnehf(28, pubkey)
        ehf_unknown_tx = self.create_mnehf(27, pubkey)

        mnehf_payload = CMnEhf()
        mnehf_payload.deserialize(BytesIO(ehf_tx.vExtraPayload))

        ehf_tx_sent = self.send_tx(ehf_tx)
        self.log.info(f"ehf tx: {ehf_tx_sent}")
        ehf_unknown_tx_sent = self.send_tx(ehf_unknown_tx)
        self.log.info(f"unknown ehf tx: {ehf_unknown_tx_sent}")
        self.sync_all()
        ehf_blockhash = self.generate(self.nodes[1], 1)[0]

        self.log.info(f"Check MnEhfTx {ehf_tx_sent} was mined in {ehf_blockhash}")
        assert ehf_tx_sent in node.getblock(ehf_blockhash)['tx']
        assert ehf_unknown_tx_sent in node.getblock(ehf_blockhash)['tx']

        self.log.info(f"MnEhf tx: '{ehf_tx}' is sent: {ehf_tx_sent}")
        self.log.info(f"MnEhf 'unknown' tx: '{ehf_unknown_tx}' is sent: {ehf_unknown_tx_sent}")
        self.log.info(f"mempool: {node.getmempoolinfo()}")
        assert_equal(node.getmempoolinfo()['size'], 0)

        while (node.getblockcount() + 1) % 4 != 0:
            self.check_fork('defined')
            self.generate(node, 1)

        self.generate(node, 1)

        for _ in range(4 // 2):
            self.check_fork('started')
            self.generate(node, 2)

        self.generate(node, 1)

        for i in range(4 // 2):
            self.check_fork('locked_in')
            self.generate(node, 2)
            if i == 1:
                self.restart_all_nodes()

        self.generate(node, 1)
        self.check_fork('active')

        fork_active_blockhash = node.getbestblockhash()
        self.log.info(f"Invalidate block: {ehf_blockhash} with tip {fork_active_blockhash}")
        for inode in self.nodes:
            inode.invalidateblock(ehf_blockhash)

        self.log.info("Expecting for fork to be defined in next blocks because no MnEHF tx here")
        self.generate(node, 4)
        self.check_fork('defined')


        self.log.info("Re-sending MnEHF for new fork")
        tx_sent_2 = self.send_tx(ehf_tx)
        ehf_blockhash_2 = self.generate(node, 1)[0]

        self.log.info(f"Check MnEhfTx again {tx_sent_2} was mined in {ehf_blockhash_2}")
        assert tx_sent_2 in node.getblock(ehf_blockhash_2)['tx']

        self.log.info(f"Generate blocks up to the next window boundary to jump to `started` status")
        while (node.getblockcount() + 1) % 4 != 0:
            self.generate(node, 1)
        self.generate(node, 1)
        self.check_fork('started')
        self.restart_node(0)
        self.check_fork('started')


        self.log.info(f"Re-consider block {ehf_blockhash} to the old MnEHF and forget new fork")
        for inode in self.nodes:
            inode.reconsiderblock(ehf_blockhash)
        assert_equal(node.getbestblockhash(), fork_active_blockhash)

        self.check_fork('active')
        self.restart_all_nodes()
        self.check_fork('active')

        self.log.info("Testing duplicate EHF signal with same bit")
        # Same quorum as the original signal: a quorum member never signs the same request id twice,
        # so only an identical payload gets its (already existing) recovered signature
        ehf_tx_duplicate = self.send_tx(self.create_mnehf(28, pubkey, quorumHash=format(mnehf_payload.quorumHash, '064x')))
        tip_blockhash = self.generate(node, 1, sync_fun=lambda: self.sync_blocks())[0]
        block = node.getblock(tip_blockhash)
        assert ehf_tx_duplicate in node.getrawmempool() and ehf_tx_duplicate not in block['tx']

        self.log.info("Testing EHF signal with same bit but with newer start time")
        self.bump_mocktime(int(60 * 60 * 24 * 14), update_schedulers=False)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks())
        self.restart_all_nodes(params=[self.mocktime, self.mocktime + 1000000])
        self.check_fork('defined')

        self.log.info("Wait MNs to sign EHF message")
        self.mine_quorum_single_member()
        self.check_fork('defined')

        self.wait_until(lambda: len(self.ehf_signals_in_mempool(self.nodes[1], 28)) == 1)
        self.generate(self.nodes[1], 4, sync_fun=self.sync_blocks)
        self.check_fork('started')
        self.generate(self.nodes[1], 4, sync_fun=self.sync_blocks)
        self.check_fork('locked_in')
        self.generate(self.nodes[1], 4, sync_fun=self.sync_blocks)
        self.check_fork('active')

        self.test_pqai_recent_quorum()

    def test_pqai_recent_quorum(self):
        node = self.nodes[0]
        _, pubkey = generate_keypair()
        early = self.create_mnehf(25, pubkey)
        late = self.create_mnehf(26, pubkey)
        # keepOldConnections of llmq_test is 3: the quorum that signed both is no longer among the newest
        for _ in range(3):
            self.mine_quorum_single_member()

        self.log.info("Open pqai's signalling window; its own EHF signal is signed and mined before the rule applies")
        for args in self.extra_args:
            args[:] = [a for a in args if not a.startswith("-vbparams=pqai:")] + ["-vbparams=pqai:0:999999999999:0:4:4:4:5:1"]
        self.restart_all_nodes()
        mn_node = self.mninfo[0].get_node(self)
        # The masternode signs on start-up or on a new tip; empty blocks give it new tips without mining the signal
        for _ in range(10):
            try:
                self.wait_until(lambda: len(self.ehf_signals_in_mempool(mn_node, 16)) == 1, timeout=5)
                break
            except AssertionError:
                self.generateblock(node, "raw(51)", [])
        pqai_signal = self.ehf_signals_in_mempool(mn_node, 16)[0]
        if pqai_signal not in node.getrawmempool():
            node.sendrawtransaction(hexstring=mn_node.getrawtransaction(pqai_signal), maxfeerate=0)
        early_txid = self.send_tx(early)
        late_txid = self.send_tx(late)
        self.generateblock(node, "raw(51)", [pqai_signal])

        def pqai():
            return get_bip9_details(node, 'pqai')

        self.log.info("Before activation a signal of a quorum that is no longer recent is mined")
        early_block = self.generateblock(node, "raw(51)", [early_txid])['hash']
        assert early_txid in node.getblock(early_block)['tx']
        # pqai's window is 4 blocks: defined, started, locked_in, active
        for _ in range(16):
            if pqai()['status_next'] == 'active':
                break
            assert late_txid in node.getrawmempool()
            self.generateblock(node, "raw(51)", [])
        assert_equal(pqai()['status_next'], 'active')

        self.log.info("The block after which the rule is in force removes such a signal from the mempool")
        assert late_txid not in node.getrawmempool()

        self.log.info("From activation the same kind of signal is refused, in the mempool and in a block")
        assert_raises_rpc_error(-26, "bad-mnhf-inactive-quorum", self.send_tx, late)
        assert_raises_rpc_error(-25, "bad-mnhf-inactive-quorum", self.generateblock, node, "raw(51)", [late.serialize().hex()])

        self.log.info("A signal of a recent quorum is still mined")
        # Not bit 26: members do not sign a second message for a request id they already signed
        fresh_txid = self.send_tx(self.create_mnehf(24, pubkey))
        self.log.info("It stays in the mempool across the blocks that mine the next quorum")
        # Kept out of block templates meanwhile
        node.prioritisetransaction(fresh_txid, -2 * COIN)
        self.mine_quorum_single_member()
        assert fresh_txid in node.getrawmempool()
        node.prioritisetransaction(fresh_txid, 2 * COIN)
        fresh_block = self.generate(node, 1)[0]
        assert fresh_txid in node.getblock(fresh_block)['tx']

        self.log.info("Blocks mined before activation stay valid")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.wait_until(lambda: node.getbestblockhash() == fresh_block)
        assert early_txid in node.getblock(early_block)['tx']

        self.test_resign_stale_signal()

    def test_resign_stale_signal(self):
        node = self.nodes[0]
        mn_node = self.mninfo[0].get_node(self)
        self.log.info("Members sign again a request whose stored signature is from a quorum that is no longer recent")
        # Old enough for the recovered signatures of the earlier signals of bit 28 to be cleaned up
        self.bump_mocktime(int(60 * 60 * 24 * 14), update_schedulers=False)
        self.generate(node, 1)
        start_time = self.mocktime + 600
        self.restart_all_nodes(params=[start_time, start_time + 1000000])
        _, pubkey = generate_keypair()
        stored = CMnEhf()
        stored.deserialize(BytesIO(self.create_mnehf(28, pubkey).vExtraPayload))
        for _ in range(3):
            self.mine_quorum_single_member()
        assert_equal(self.ehf_signals_in_mempool(mn_node, 28), [])

        self.bump_mocktime(600, update_schedulers=False)
        with mn_node.assert_debug_log(["is no longer valid, signing again"]):
            while node.getblockheader(node.getbestblockhash())['mediantime'] < start_time:
                self.generate(node, 1)
            self.wait_until(lambda: len(self.ehf_signals_in_mempool(mn_node, 28)) == 1)
        txid = self.ehf_signals_in_mempool(mn_node, 28)[0]
        signal = mn_node.getrawtransaction(txid, True)['mnhfTx']['signal']
        assert signal['quorumHash'] != format(stored.quorumHash, '064x')
        self.sync_mempools()
        block = self.generate(node, 1)[0]
        assert txid in node.getblock(block)['tx']

if __name__ == '__main__':
    MnehfTest().main()
