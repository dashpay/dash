// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <index/addressindex_util.h>

#include <hash.h>
#include <index/addressindex_types.h>
#include <script/script.h>
#include <span.h>
#include <uint256.h>

bool AddressBytesFromScript(const CScript& script, AddressType& address_type, uint160& address_bytes)
{
    if (script.IsPayToScriptHash()) {
        address_type = AddressType::P2SH;
        address_bytes = uint160{Span{script}.subspan(2, uint160::size())};
    } else if (script.IsPayToPublicKeyHash()) {
        address_type = AddressType::P2PK_OR_P2PKH;
        address_bytes = uint160{Span{script}.subspan(3, uint160::size())};
    } else if (script.IsPayToPublicKey()) {
        address_type = AddressType::P2PK_OR_P2PKH;
        address_bytes = Hash160(Span{script}.subspan(1, script.size() - 2));
    } else {
        address_type = AddressType::UNKNOWN;
        address_bytes.SetNull();
        return false;
    }
    return true;
}
