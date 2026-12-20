/**
 * Copyright (c) 2013-2014 Tomas Dzetkulic
 * Copyright (c) 2013-2014 Pavol Rusnak
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 * OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 * ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

#ifndef BITCOIN_WALLET_BIP39_H
#define BITCOIN_WALLET_BIP39_H

#include <support/allocators/secure.h>

#include <cstddef>

struct CExtKey;

class CMnemonic
{
public:
    //! ToSeed caps the salt ("mnemonic" + passphrase) at 256 bytes, so passphrase bytes past this limit are ignored
    static constexpr size_t MAX_PASSPHRASE_BYTES{248};
    //! Longest passphrase accepted with -allow-deprecated-long-mnemonics, the most CHDChain::SetMnemonic stores
    static constexpr size_t MAX_DEPRECATED_PASSPHRASE_BYTES{256};

    static SecureString Generate(int strength);    // strength in bits
    static SecureString FromData(const SecureVector& data, int len);
    static bool Check(const SecureString& mnemonic);
    static void ToSeed(const SecureString& mnemonic, const SecureString& passphrase, SecureVector& seedRet);
    //! The BIP32 master key of the seed that ToSeed makes
    static CExtKey ToMasterKey(const SecureString& mnemonic, const SecureString& passphrase);
};

#endif // BITCOIN_WALLET_BIP39_H
