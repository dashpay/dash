### Verify Binaries

#### Preparation

Dash Core releases are signed by a number of public keys on the basis
of the [guix.sigs repository](https://github.com/dashpay/guix.sigs/). When
verifying binary downloads, you (the end user) decide which of these public keys you
trust and then use that trust model to evaluate the signature on a file that contains
hashes of the release binaries. The downloaded binaries are then hashed and compared to
the signed checksum file.

First, you have to figure out which public keys to recognize. Browse the [list of frequent
builder-keys](https://github.com/dashpay/guix.sigs/tree/master/builder-keys) and
decide which of these keys you would like to trust. For each key you want to trust, you
must obtain that key for your local GPG installation.

A stale local GPG keyring may miss revocations.
Keyserver updates can reveal which keys you request.

You can obtain these keys by
  - through a browser using a key server (e.g. keyserver.ubuntu.com),
  - manually using the `gpg --keyserver <url> --recv-keys <key>` command, or
  - you can run the packaged `verify.py --import-keys ...` script to
    have it automatically retrieve unrecognized keys.

#### Usage

This script attempts to download the clearsigned checksum file `SHA256SUMS.asc` from GitHub releases (`https://github.com/dashpay/dash/releases`)
and `https://dashcore-binaries.thepasta.org`.

It first checks if the checksum file is valid based upon a plurality of signatures, and
then downloads the release files specified in the checksum file, and checks if the
hashes of the release files are as expected. Signatures from keys that GPG reports as
expired or revoked (`EXPKEYSIG`, `REVKEYSIG`, or `KEYREVOKED`) are reported as `EXPIRED SIGNATURE` or
`REVOKED SIGNATURE` warnings and do not count toward that plurality by default, regardless of when
the signature was made. For older releases, `--allow-expired` or `BINVERIFY_ALLOW_EXPIRED=1`
also counts expired signatures. Revoked ones never count. Successful JSON output lists
expired signatures separately in `expired_sigs`.

If we encounter pubkeys in the signature file that we do not recognize, the script
can prompt the user as to whether they'd like to download the pubkeys. To enable
this behavior, use the `--import-keys` flag.

The script returns 0 if everything passes the checks. It returns 1 if either the
signature check or the hash check doesn't pass. An exit code of >2 indicates an error.

See the `Config` object for various options.

#### Examples

Validate releases with default settings:
```sh
./contrib/verify-binaries/verify.py pub 22.0.0
```

By default at least 3 good signatures are required, and a release with fewer fails with exit
code 9. For example, 24.0.7 has 2. Lowering the threshold means relying on fewer builders, so
it has to be requested:

```sh
./contrib/verify-binaries/verify.py --min-good-sigs 2 pub 24.0.7
```

Include expired keys when verifying an older release:

```sh
./contrib/verify-binaries/verify.py --allow-expired pub 23.1.7
```

Get JSON output and don't prompt for user input (no auto key import):

```sh
./contrib/verify-binaries/verify.py --json pub 22.0.0-x86
./contrib/verify-binaries/verify.py --json --min-good-sigs 1 pub 24.1.0-rc.3-linux-gnu
```

Rely only on local GPG state and manually specified keys, while requiring a
threshold of at least 2 good signatures. `--trusted-keys` takes the long IDs of the keys
that made the signatures, which can be subkeys. It only changes which signatures are
reported as trusted: good signatures from other keys in your keyring still count:
```sh
./contrib/verify-binaries/verify.py \
    --trusted-keys 16A695332E3224B3,2176C4A5D01EA524 \
    --min-good-sigs 2 pub 24.0.7-linux
```

If you only want to download the binaries for a certain architecture and/or platform, add the corresponding suffix, e.g.:

```sh
./contrib/verify-binaries/verify.py pub 22.0.0-x86_64-linux
./contrib/verify-binaries/verify.py --min-good-sigs 1 pub 24.1.0-rc.3-darwin
./contrib/verify-binaries/verify.py --min-good-sigs 2 pub 24.0.7-win64-setup.exe
```

If you do not want to keep the downloaded binaries, specify the cleanup option.

```sh
./contrib/verify-binaries/verify.py pub --cleanup 22.0.0
```

Use the bin subcommand to verify all files listed in a local checksum file. The checksums
are read from the clearsigned `SHA256SUMS.asc` next to it; `SHA256SUMS` itself is neither
read nor written.

```sh
./contrib/verify-binaries/verify.py bin SHA256SUMS
```

Verify only a subset of the files listed in a local checksum file

```sh
./contrib/verify-binaries/verify.py --min-good-sigs 2 bin ~/Downloads/SHA256SUMS \
    ~/Downloads/dashcore-24.0.7-x86_64-linux-gnu.tar.gz \
    ~/Downloads/dashcore-24.0.7-aarch64-linux-gnu.tar.gz
```
