#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Registers the post-quantum keys of every masternode of a devnet over RPC, with one ProUpPqTx
(type 19) each: the lattice owner, voting and operator keys, the operator's key on BLS24-509
(role 4) and a predefined withdrawal address.

    pq_register.py CONFIG keygen     make every key; write each masternode's dash.conf lines
    pq_register.py CONFIG register   send the ProUpPqTx of every masternode that lacks its keys
    pq_register.py CONFIG status     the deployments, what the chain says of every masternode
                                     against the state file, and the share of valid masternodes
                                     with a BLS24-509 key

CONFIG is a JSON file (mode 0600):

    {"wallet": {"url": "http://127.0.0.1:<rpcport>/wallet/<name>", "user": "...", "password": "..."},
     "masternodes": [{"name": "mn1", "proTxHash": "...", "withdrawal_address": "<optional>",
                      "rpc": {"url": "...", "user": "...", "password": "..."}}],
     "state": "pq-register-keys.json", "fee_amount": 0.05}

The wallet must hold each masternode's ECDSA owner key and its collateral's key: it signs the
transaction with the first and the withdrawal address consent with the second. Every subcommand
can be run again: what the chain already has is skipped, what was sent and is not mined yet is
waited for. Seeds go to the state file and to conf/<name>.conf (both of mode 0600), never to
stdout unless --show-secrets is given. Python 3 standard library only.
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

ROLES = ("owner", "voting", "operator", "operatorBls24")
SWITCH_SHARE = 0.8


class RpcError(Exception):
    pass


class Rpc:
    def __init__(self, conf):
        self.url = conf["url"]
        token = base64.b64encode(f"{conf['user']}:{conf['password']}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "pqreg", "method": method, "params": list(params)}).encode()
        request = urllib.request.Request(self.url, data=body, headers=self.headers)
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                reply = json.loads(response.read())
        except urllib.error.HTTPError as e:
            try:
                reply = json.loads(e.read())
            except ValueError:
                raise RpcError(f"{method}: HTTP {e.code}") from None
        if reply.get("error"):
            raise RpcError(f"{method}: {reply['error'].get('message')} ({reply['error'].get('code')})")
        return reply["result"]


class State:
    def __init__(self, path):
        self.path = path
        self.data = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)

    def of(self, pro_tx_hash):
        return self.data.setdefault(pro_tx_hash, {})

    def save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)


def say(text):
    print(text, flush=True)


def deployment(wallet, name):
    """The deployment's entry, or {} where it has never been active (getdeploymentinfo omits it then)"""
    return wallet("getdeploymentinfo")["deployments"].get(name, {})


def wait_mined(wallet, txids, what, timeout=3600):
    """Waits until every transaction has a confirmation"""
    pending = dict(txids)
    start = time.time()
    while pending:
        for name, txid in list(pending.items()):
            try:
                if wallet("getrawtransaction", txid, True).get("confirmations", 0) >= 1:
                    say(f"  {name}: {what} mined ({txid})")
                    del pending[name]
            except RpcError:
                pass  # not known to this node yet
        if pending:
            if time.time() - start > timeout:
                sys.exit(f"Not mined after {timeout} s: {pending}. Run the same subcommand again later.")
            time.sleep(15)


def fee_addresses(wallet, state, masternodes, amount):
    """One funded address of the wallet per masternode, so that no fee waits for another's change"""
    missing = [mn for mn in masternodes if "fee" not in state.of(mn["proTxHash"])]
    if not missing:
        return
    outputs = {}
    for mn in missing:
        address = wallet("getnewaddress")
        state.of(mn["proTxHash"])["fee"] = address
        outputs[address] = amount
    state.save()
    txid = wallet("sendmany", "", outputs)
    say(f"Funded {len(outputs)} fee addresses with {amount} each: {txid}")
    wait_mined(wallet, {"fee funding": txid}, "funding")


def registered(chain_pq, entry):
    """Whether the chain has every key of the state file for the masternode, and an address"""
    return (chain_pq.get("ownerKeyId"), chain_pq.get("votingKeyId"), chain_pq.get("operatorKeyId"),
            chain_pq.get("pubKeyOperatorBls24"), chain_pq.get("withdrawalAddressSet")) == (
        entry["owner"]["keyId"], entry["voting"]["keyId"], entry["operator"]["keyId"],
        entry["operatorBls24"]["publicKey"], True)


def bls24_secret(wallet, entry):
    """The secret key on BLS24-509 that -masternodebls24privkey takes, made of the role 4 seed"""
    if "secret" not in entry:
        made = wallet("bls24", "fromseed", entry["seed"])
        if made["public"] != entry["publicKey"]:
            sys.exit(f"bls24 fromseed gives the public key {made['public']}, pq_keygen gave {entry['publicKey']}")
        entry["secret"] = made["secret"]
    return entry["secret"]


def cmd_keygen(config, wallet, state, args):
    os.makedirs("conf", exist_ok=True)
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        for role in ROLES:
            if role not in entry:
                made = wallet("protx", "pq_keygen", role)
                entry[role] = {"seed": made["seed"], "keyId": made["keyId"], "publicKey": made["publicKey"]}
                state.save()
        lines = [f"masternodepqkey={entry['operator']['seed']}",
                 f"masternodebls24privkey={bls24_secret(wallet, entry['operatorBls24'])}"]
        state.save()
        path = os.path.join("conf", f"{mn['name']}.conf")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("".join(line + "\n" for line in lines))
        say(f"{mn['name']}: keys ready; its dash.conf lines are in {path}")
        if args.show_secrets:
            for line in lines:
                say("  " + line)
    say(f"Every seed is in {state.path} (mode 0600). Keep it: the owner seed controls the masternode once registered.")


def cmd_register(config, wallet, state, args):
    if not deployment(wallet, "pqai").get("active"):
        sys.exit("deployments.pqai is not active yet: type 19 is refused before it.")
    fee_addresses(wallet, state, config["masternodes"], config.get("fee_amount", 0.05))
    sent = {}
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        if any(role not in entry for role in ROLES):
            sys.exit("Run 'keygen' first.")
        if registered(wallet("protx", "info", mn["proTxHash"])["state"].get("pq", {}), entry):
            say(f"  {mn['name']}: already registered")
            continue
        if "tx" not in entry:
            entry.setdefault("withdrawal_address", mn.get("withdrawal_address") or wallet("getnewaddress"))
            state.save()
            keys = {role: entry[role]["seed"] for role in ROLES}
            result = wallet("protx", "pq_register", mn["proTxHash"], keys, entry["withdrawal_address"], "", entry["fee"])
            entry["tx"] = result["txid"]
            state.save()
            for warning in result.get("warnings", []):
                say(f"  {mn['name']}: warning: {warning}")
        sent[mn["name"]] = entry["tx"]
    wait_mined(wallet, sent, "key registration")
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        chain = wallet("protx", "info", mn["proTxHash"])["state"].get("pq", {})
        say(f"  {mn['name']}: {'ok' if registered(chain, entry) else 'NOT AS EXPECTED: ' + json.dumps(chain)}; "
            f"withdrawal address {entry.get('withdrawal_address')}")
        try:
            status = Rpc(mn["rpc"])("masternode", "status").get("pqOperatorKey", {})
            say(f"    its node: pqOperatorKey {status.get('status')}, required from {status.get('requiredFromHeight')}")
        except (RpcError, OSError, KeyError) as e:
            say(f"    its node: not reachable ({e})")
    say("Restart each masternode with its conf/<name>.conf lines before the height its node reports above.")


def key_state(on_chain, in_state):
    """A key the chain names against the one the state file has for the role"""
    if not on_chain:
        return "MISSING" if in_state else "none"
    if in_state and on_chain != in_state:
        return "MISMATCH (not the key of the state file)"
    return "ok" if in_state else "set (not in the state file)"


def node_state(mn):
    """What the masternode's own node says of its lattice key. Which key on BLS24-509 it runs with no
    RPC shows: a node without masternodebls24privkey takes no part in the quorums on BLS24-509."""
    try:
        status = Rpc(mn["rpc"])("masternode", "status").get("pqOperatorKey")
    except RpcError as e:
        return f"answers, but: {e}"
    except (OSError, KeyError) as e:
        return f"not reachable ({e})"
    return f"pqOperatorKey {status['status']}" if status else "answers"


def cmd_status(config, wallet, state, args):
    say(f"height {wallet('getblockcount')}; " + ", ".join(
        f"{name} {deployment(wallet, name).get('bip9', {}).get('status', 'defined')}" for name in ("pqai", "pqai2")))
    for mn in config["masternodes"]:
        chain = wallet("protx", "info", mn["proTxHash"])["state"]
        pq = chain.get("pq", {})
        say(f"  {mn['name']}: lattice {key_state(pq.get('operatorKeyId'), state.of(mn['proTxHash']).get('operator', {}).get('keyId'))}, "
            f"BLS24-509 {key_state(pq.get('pubKeyOperatorBls24'), state.of(mn['proTxHash']).get('operatorBls24', {}).get('publicKey'))}, "
            f"withdrawal address {pq.get('withdrawalAddress', 'none')}, "
            f"PoSeBanHeight {chain.get('PoSeBanHeight')}; its node {node_state(mn)}")
    shares = {}
    for mn in wallet("protx", "list", "valid", True):
        kind = "evo" if mn.get("type") == "Evo" else "regular"
        total, with_key = shares.get(kind, (0, 0))
        shares[kind] = (total + 1, with_key + bool(mn["state"].get("pq", {}).get("pubKeyOperatorBls24")))
    for kind, (total, with_key) in sorted(shares.items()):
        say(f"valid {kind} masternodes with a BLS24-509 key: {with_key} of {total}"
            f"{'' if with_key >= SWITCH_SHARE * total else f' (below the {SWITCH_SHARE:.0%} the switch waits for)'}")
    say(f"protx pq_status: {json.dumps(wallet('protx', 'pq_status'))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("config")
    parser.add_argument("command", choices=["keygen", "register", "status"])
    parser.add_argument("--show-secrets", action="store_true", help="also print the dash.conf lines (keygen)")
    args = parser.parse_args()
    if os.stat(args.config).st_mode & 0o077:
        say(f"Warning: {args.config} holds RPC passwords and can be read by others: chmod 600 it.")
    with open(args.config, encoding="utf-8") as f:
        config = json.load(f)
    wallet = Rpc(config["wallet"])
    state = State(config.get("state", "pq-register-keys.json"))
    {"keygen": cmd_keygen, "register": cmd_register, "status": cmd_status}[args.command](config, wallet, state, args)


if __name__ == "__main__":
    main()
