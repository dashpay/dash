#!/usr/bin/env python3

import json
import os
import sys
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path
from unittest import mock


def main():
    """Tests ordered roughly from faster to slower."""
    test_unsigned_sums_are_ignored()
    expect_code(run_verify("", "pub", '0.32'), 4, "Nonexistent version should fail")
    expect_code(run_verify("", "pub", '0.32.awefa.12f9h'), 11, "Malformed version should fail")
    expect_code(run_verify('--min-good-sigs 20', "pub", "24.0.2"), 9, "--min-good-sigs 20 should fail")

    print("- testing verification (24.0.2-x86_64-linux-gnu.tar.gz)", flush=True)
    _2402_x86_64_linux_gnu = run_verify("--json", "pub", "24.0.2-x86_64-linux-gnu.tar.gz")
    try:
        result = json.loads(_2402_x86_64_linux_gnu.stdout.decode())
    except Exception:
        print("failed on 24.0.2-x86_64-linux-gnu.tar.gz --json:")
        print_process_failure(_2402_x86_64_linux_gnu)
        raise

    expect_code(_2402_x86_64_linux_gnu, 0, "24.0.2-x86_64-linux-gnu.tar.gz should succeed")
    v = result['verified_binaries']
    assert result['good_trusted_sigs']
    assert len(v) == 1
    assert v['dashcore-24.0.2-x86_64-linux-gnu.tar.gz'] == '347e1c49ec2d37c1e5544ee7e16c91fda9d7ef007a62036130c0924c867dcc84'

    print("- testing verification (24.0.2)", flush=True)
    _2402 = run_verify("--json", "pub", "24.0.2")
    try:
        result = json.loads(_2402.stdout.decode())
    except Exception:
        print("failed on 24.0.2 --json:")
        print_process_failure(_2402)
        raise

    expect_code(_2402, 0, "24.0.2 should succeed")
    v = result['verified_binaries']
    assert result['good_trusted_sigs']
    assert v['dashcore-24.0.2-aarch64-linux-gnu.tar.gz'] == '26184fc0925508be207ace7462aaf5f434697459c7c84ca16250e3e879839fc2'
    assert v['dashcore-24.0.2-x86_64-apple-darwin.tar.gz'] == '3139fdb1f5cc421c4de2c759d0736ced904a648d060cd71bc28dd1fac5932560'
    assert v['dashcore-24.0.2-x86_64-linux-gnu.tar.gz'] == '347e1c49ec2d37c1e5544ee7e16c91fda9d7ef007a62036130c0924c867dcc84'


@mock.patch.dict(os.environ)
def test_unsigned_sums_are_ignored():
    with tempfile.TemporaryDirectory() as tmp:
        os.environ['GNUPGHOME'] = tmp
        gpg = ['gpg', '--batch', '--quiet', '--pinentry-mode', 'loopback', '--passphrase', '']
        binary = Path(tmp) / 'dashcore.tar.gz'
        sums = Path(tmp) / 'SHA256SUMS'

        subprocess.run([*gpg, '--quick-generate-key', 'Test Builder'], check=True)
        sums.write_text(f"{sha256(b'genuine').hexdigest()}  {binary.name}\n")
        subprocess.run([*gpg, '--clearsign', str(sums)], check=True)
        sums.write_text(f"{sha256(b'tampered').hexdigest()}  {binary.name}\n")
        sums.chmod(0o444)

        binary.write_bytes(b'tampered')
        expect_code(run_verify('--min-good-sigs 1', 'bin', f'{sums} {binary}'), 1, "Binary matching only the unsigned SHA256SUMS should fail")
        binary.write_bytes(b'genuine')
        expect_code(run_verify('--min-good-sigs 1', 'bin', f'{sums} {binary}'), 0, "Binary matching the signed SHA256SUMS.asc should succeed")


def run_verify(global_args: str, command: str, command_args: str) -> subprocess.CompletedProcess:
    maybe_here = Path.cwd() / 'verify.py'
    path = maybe_here if maybe_here.exists() else Path.cwd() / 'contrib' / 'verify-binaries' / 'verify.py'

    if command == "pub":
        command += " --cleanup"

    return subprocess.run(
        f"{path} {global_args} {command} {command_args}",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True)


def expect_code(completed: subprocess.CompletedProcess, expected_code: int, msg: str):
    if completed.returncode != expected_code:
        print(f"{msg!r} failed: got code {completed.returncode}, expected {expected_code}")
        print_process_failure(completed)
        sys.exit(1)
    else:
        print(f"✓ {msg!r} passed")


def print_process_failure(completed: subprocess.CompletedProcess):
    print(f"stdout:\n{completed.stdout.decode()}")
    print(f"stderr:\n{completed.stderr.decode()}")


if __name__ == '__main__':
    main()
