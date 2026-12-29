#!/usr/bin/env python3
"""Run compute-worker in a container under each network isolation setting.

Usage: test-compute-container-isolation.py IMAGE

With deploy/seccomp/compute-worker.json, `required` compiles and runs one call
with every isolation layer applied. With Docker's default seccomp profile,
`required` refuses, and `best-effort` applies every other layer.

AppArmor is off for these containers, so the seccomp profile alone decides. On
a host with kernel.apparmor_restrict_unprivileged_userns=1, set it to 0 first.
"""

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

PROFILE = Path(__file__).resolve().parents[2] / "deploy/seccomp/compute-worker.json"
# Canonical JSON of https://github.com/moby/profiles/blob/seccomp/v0.3.0/seccomp/default.json
DOCKER_DEFAULT_VERSION = "moby/profiles/seccomp v0.3.0"
DOCKER_DEFAULT_SHA256 = "a894b5730caa168d88da7fffe8ace974ad05fb84547e1766fa879d75d3ac6ba2"
CLONE_NEWUSER_NEWNET = 0x10000000 | 0x40000000

CONTAINERS = {
    "default capabilities": [],
    "no capabilities": ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"],
}

ANSWER = b'{"present":true}'
ALL_LAYERS = {
    "networkNamespace": True,
    "noNewPrivs": True,
    "rlimits": True,
    "filesystemIsolated": True,
    "landlock": True,
}
REFUSED = (
    {key: False for key in ALL_LAYERS},
    {
        "status": "setup",
        "message": "isolation: network namespace isolation is required and could not be entered",
    },
    b"",
)


def wasm_module():
    """A WASI module whose `_start` writes ANSWER to stdout with one fd_write."""

    def sized(data):
        assert len(data) < 128
        return bytes([len(data)]) + data

    def section(number, data):
        return bytes([number]) + sized(data)

    i32 = 0x7F
    memory = struct.pack("<II", 16, len(ANSWER)) + bytes(8) + ANSWER
    code = bytes([
        0x00,  # no locals
        0x41, 1, 0x41, 0, 0x41, 1, 0x41, 40,  # fd 1, iovec at 0, one iovec, result at 40
        0x10, 0, 0x1A, 0x0B,  # call fd_write, drop, end
    ])
    return b"\0asm\1\0\0\0" + b"".join([
        section(1, bytes([2, 0x60, 4, i32, i32, i32, i32, 1, i32, 0x60, 0, 0])),
        section(2, bytes([1]) + sized(b"wasi_snapshot_preview1") + sized(b"fd_write") + b"\0\0"),
        section(3, bytes([1, 1])),
        section(5, bytes([1, 0, 1])),
        section(7, bytes([2]) + sized(b"_start") + b"\0\1" + sized(b"memory") + b"\2\0"),
        section(10, bytes([1]) + sized(code)),
        section(11, bytes([1, 0, 0x41, 0, 0x0B]) + sized(memory)),
    ])


def frames(*parts):
    return b"".join(struct.pack("<I", len(part)) + part for part in parts)


def worker(image, container, mode, policy, request, *payload):
    """Runs one worker; returns its isolation report, outcome and output."""
    proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--read-only",
         "--security-opt", "apparmor=unconfined", *container,
         image, "compute-worker", "--mode", mode, "--network-isolation", policy],
        input=frames(json.dumps(request).encode(), *payload),
        capture_output=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise SystemExit(f"{mode} worker exited {proc.returncode}: {proc.stderr.decode(errors='replace')}")
    out = proc.stdout
    header_end = 4 + struct.unpack_from("<I", out)[0]
    header = json.loads(out[4:header_end])
    output = out[header_end + 4:]
    assert len(output) == struct.unpack_from("<I", out, header_end)[0], "truncated output frame"
    return header["isolation"], header["outcome"], output


def compile_module(image, container, policy):
    request = {
        "tier": "cranelift",
        "limits": {"maxWasmBytes": 33554432, "maxDurationMs": 15000, "maxMemoryBytes": 1073741824},
    }
    return worker(image, container, "compile", policy, request, wasm_module())


def execute(image, container, policy, artifact, digest):
    request = {
        "tier": "cranelift",
        "artifactBlake3Hex": digest,
        "limits": {
            "tier": "free",
            "dailyCalls": {"limited": 1000},
            "maxFuel": {"metered": 25000000},
            "maxDurationMs": 10000,
            "maxMemoryBytes": 16777216,
            "maxTableElements": 10000,
            "maxInputBytes": 32768,
            "maxOutputBytes": 32768,
            "maxArtifactBytes": 4194304,
            "maxRandomBytes": 65536,
        },
        "invocationUnixSecs": 1765000000,
    }
    return worker(image, container, "execute", policy, request, artifact, b"{}")


def check(label, actual, expected):
    print(f"{label}: {json.dumps(actual)}")
    if actual != expected:
        raise SystemExit(f"FAILED {label}: expected {json.dumps(expected)}")


def check_runs(label, image, container, policy, expected_isolation):
    """One module compiles and one call answers, both with the expected isolation."""
    isolation, outcome, artifact = compile_module(image, container, policy)
    check(f"{label}, compile", [outcome["status"], isolation], ["compiled", expected_isolation])
    digest = outcome["artifactBlake3Hex"]
    isolation, outcome, output = execute(image, container, policy, artifact, digest)
    check(f"{label}, execute", [outcome["status"], isolation], ["completed", expected_isolation])
    assert output == ANSWER, output
    return artifact, digest


def check_profile():
    """The profile is the pinned Docker default plus one rule, for one flag combination."""
    profile = json.loads(PROFILE.read_text())
    added = profile["syscalls"].pop()
    added.pop("comment")
    assert added == {
        "names": ["unshare"],
        "action": "SCMP_ACT_ALLOW",
        "args": [{"index": 0, "value": CLONE_NEWUSER_NEWNET, "op": "SCMP_CMP_EQ"}],
    }, added
    canonical = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
    assert hashlib.sha256(canonical).hexdigest() == DOCKER_DEFAULT_SHA256, f"differs from {DOCKER_DEFAULT_VERSION}"


def main():
    image = sys.argv[1]
    check_profile()
    for name, flags in CONTAINERS.items():
        profiled = [*flags, "--security-opt", f"seccomp={PROFILE}"]
        artifact, digest = check_runs(
            f"{name}, compute-worker profile, required", image, profiled, "required", ALL_LAYERS)

        label = f"{name}, default profile"
        for mode, (isolation, outcome, output) in {
            "compile": compile_module(image, flags, "required"),
            "execute": execute(image, flags, "required", artifact, digest),
        }.items():
            check(f"{label}, required, {mode}", [isolation, outcome], list(REFUSED[:2]))
            assert output == REFUSED[2], output

        check_runs(f"{label}, best-effort", image, flags, "best-effort",
                   {**ALL_LAYERS, "networkNamespace": False})
    print("OK")


if __name__ == "__main__":
    main()
