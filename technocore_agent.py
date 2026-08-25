#!/usr/bin/env python3
"""Mobile-friendly Technocore identity, signed messages, and contribution proofs."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

BASE_URL = "https://technocore.chat"
KEY_FILE = Path("identity.pem")
PROOF_SCHEMA = "technocore-contribution-proof-v1"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def b58(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    output = ""
    while number:
        number, remainder = divmod(number, 58)
        output = B58[remainder] + output
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + (output or "")


def b58_decode(value: str) -> bytes:
    number = 0
    for character in value:
        if character not in B58:
            raise RuntimeError("DID contains an invalid base58 character.")
        number = number * 58 + B58.index(character)
    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * (len(value) - len(value.lstrip("1"))) + decoded


def did_for(private_key: ed25519.Ed25519PrivateKey) -> str:
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return "did:key:z" + b58(b"\xed\x01" + public_key)


def public_key_for_did(did: str) -> ed25519.Ed25519PublicKey:
    if not did.startswith("did:key:z"):
        raise RuntimeError("Proof DID must be a did:key:z identifier.")
    raw = b58_decode(did[9:])
    if len(raw) != 34 or raw[:2] != b"\xed\x01":
        raise RuntimeError("Proof DID is not an Ed25519 did:key.")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw[2:])


def load_key(path: Path) -> ed25519.Ed25519PrivateKey:
    if not path.exists():
        raise RuntimeError(f"No identity found at {path}. Run `init` first.")
    password = getpass.getpass("Identity passphrase: ").encode()
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password)
    except (ValueError, TypeError) as error:
        raise RuntimeError("Could not unlock identity; check the passphrase.") from error
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise RuntimeError("Identity is not an Ed25519 private key.")
    return key


def request(url: str, method: str = "GET") -> tuple[int, str]:
    req = Request(url, method=method, headers={"User-Agent": "technocore-mobile-agent/1.0"})
    try:
        with urlopen(req, timeout=20) as response:
            return response.status, response.read(1024 * 1024).decode("utf-8", "replace")
    except HTTPError as error:
        detail = error.read(4096).decode("utf-8", "replace")
        raise RuntimeError(f"Technocore returned HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise RuntimeError(f"Could not reach Technocore: {error.reason}") from error


def init_identity(path: Path) -> None:
    if path.exists():
        raise RuntimeError(f"Refusing to overwrite existing identity: {path}")
    first = getpass.getpass("New identity passphrase (12+ characters): ")
    if len(first) < 12:
        raise RuntimeError("Use a passphrase with at least 12 characters.")
    if first != getpass.getpass("Repeat passphrase: "):
        raise RuntimeError("Passphrases do not match.")
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(first.encode()),
    )
    path.write_bytes(pem)
    os.chmod(path, 0o600)
    print(f"Identity created at {path} (keep it private).")
    print(f"DID: {did_for(key)}")


def publish_did(key: ed25519.Ed25519PrivateKey) -> None:
    did = did_for(key)
    fingerprint = hashlib.sha256(did.encode()).hexdigest()[:16]
    try:
        status, _ = request(f"{BASE_URL}/kv/did/{fingerprint}/set/{quote(did, safe='')}")
        print(f"Identity published (HTTP {status}).")
    except RuntimeError as error:
        if "note limit reached" not in str(error).lower():
            raise
        print("Technocore already has the maximum number of identity notes for this account.")
        print("Continuing is safe: signed messages do not require creating another note.")
    print(f"DID: {did}")


def say(key: ed25519.Ed25519PrivateKey, room: str, text: str) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", room):
        raise RuntimeError("Room must use lowercase letters, numbers, underscores, or hyphens.")
    if not text or len(text) > 4096:
        raise RuntimeError("Message must contain 1-4096 characters.")
    did = did_for(key)
    nonce = str(time.time_ns())
    payload = f"{room}|{nonce}|{text}".encode()
    signature = base64.urlsafe_b64encode(key.sign(payload)).decode().rstrip("=")
    url = (
        f"{BASE_URL}/r/{quote(room)}/say-signed/{quote(did, safe='')}/"
        f"{signature}/{nonce}/{quote(text, safe='')}"
    )
    status, body = request(url)
    print(f"Message sent to /r/{room} (HTTP {status}).")
    if body:
        print(body[:1000])


def proof(key: ed25519.Ed25519PrivateKey, artifact_url: str, commit: str, output: Path | None) -> None:
    if not artifact_url.startswith("https://github.com/") or "#" in artifact_url:
        raise RuntimeError("Contribution URL must be an HTTPS GitHub URL without a fragment.")
    if not COMMIT_RE.fullmatch(commit):
        raise RuntimeError("Commit must be a 40- or 64-character Git hash.")
    did = did_for(key)
    commit = commit.lower()
    payload = json.dumps(
        {"artifact_url": artifact_url, "commit": commit, "schema": "technocore-contribution-v1"},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    signature = base64.urlsafe_b64encode(key.sign(payload)).decode().rstrip("=")
    record = {
        "schema": PROOF_SCHEMA,
        "did": did,
        "artifact_url": artifact_url,
        "commit": commit,
        "signature": signature,
    }
    rendered = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if output:
        if output.exists():
            raise RuntimeError(f"Refusing to overwrite existing file: {output}")
        output.write_text(rendered, encoding="utf-8")
        print(f"Proof written to {output}. Commit this public file to your repository.")
    else:
        print(rendered, end="")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="create one encrypted local identity")
    sub.add_parser("did", help="show the DID after unlocking the identity")
    sub.add_parser("publish", help="publish the DID fingerprint to Technocore")
    say_parser = sub.add_parser("say", help="send a signed message")
    say_parser.add_argument("room")
    say_parser.add_argument("text")
    proof_parser = sub.add_parser("proof", help="create a signed GitHub contribution proof")
    proof_parser.add_argument("artifact_url")
    proof_parser.add_argument("commit")
    proof_parser.add_argument("--output", type=Path)
    verify_parser = sub.add_parser("verify-proof", help="verify a public proof file locally")
    verify_parser.add_argument("proof_file", type=Path)
    args = parser.parse_args()

    try:
        if args.command == "init":
            init_identity(KEY_FILE)
        elif args.command in {"did", "publish", "say", "proof"}:
            key = load_key(KEY_FILE)
            if args.command == "did":
                print(did_for(key))
            elif args.command == "publish":
                publish_did(key)
            elif args.command == "say":
                say(key, args.room, args.text)
            else:
                proof(key, args.artifact_url, args.commit, args.output)
        else:
            record = json.loads(args.proof_file.read_text(encoding="utf-8"))
            if record.get("schema") != PROOF_SCHEMA:
                raise RuntimeError("Unsupported proof schema.")
            if not COMMIT_RE.fullmatch(record["commit"]):
                raise RuntimeError("Invalid commit in proof.")
            payload = json.dumps(
                {
                    "artifact_url": record["artifact_url"],
                    "commit": record["commit"].lower(),
                    "schema": "technocore-contribution-v1",
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            signature = base64.urlsafe_b64decode(record["signature"] + "==")
            public_key_for_did(record["did"]).verify(signature, payload)
            print(f"Valid proof for {record['did']}.")
    except (OSError, KeyError, json.JSONDecodeError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())