"""Local helper for a collector's machine credential (D-13). It sends nothing and contacts nothing.

  keygen --out DIR           write an Ed25519 key pair: DIR/collector.key (private, mode 0600) and DIR/collector.pub
                             (the base64 text to register under AI governance, Cloud and collectors)
  sign --key FILE --tenant ID --credential ID BATCH.json
                             print the four request headers for the exact bytes of BATCH.json, as JSON
  sign --decision --key FILE --tenant ID --credential ID REQUEST.json
                             the same for one decision request of an agent runtime (POST /api/v1/ai/decisions/signed);
                             a signature made for a batch is not valid for a decision request, and the other way round

Keep the private key on the collector. Never commit it and never paste it into the console: only the public key is
registered. Send the batch yourself, with the file's bytes unchanged, for example:
  curl --data-binary @BATCH.json -H "Content-Type: application/json" -H "X-ACIP-Tenant: ..." ... \\
       https://HOST/api/v1/ai/events/signed-batches
"""
import argparse
import base64
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from packages.aigov import machine  # noqa: E402


def keygen(out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    private, public = out / "collector.key", out / "collector.pub"
    if private.exists() or public.exists():
        print(f"refused: {private} or {public} already exists; nothing was overwritten", file=sys.stderr)
        return 2
    key = Ed25519PrivateKey.generate()
    fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    text = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    public.write_text(text + "\n")
    print(f"private key: {private} (keep it on the collector)\npublic key to register: {text}")
    return 0


def sign(key_file: Path, tenant: str, credential: str, batch: Path, decision: bool = False) -> int:
    key = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        print("refused: the key file does not hold an Ed25519 private key", file=sys.stderr)
        return 2
    version = machine.DECISION_MESSAGE_VERSION if decision else machine.MESSAGE_VERSION
    print(json.dumps(machine.sign(key, tenant, credential, datetime.now(UTC).isoformat(), batch.read_bytes(), version), indent=2))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("sign")
    s.add_argument("--key", type=Path, required=True)
    s.add_argument("--tenant", required=True)
    s.add_argument("--credential", required=True)
    s.add_argument("--decision", action="store_true", help="sign a decision request instead of an event batch")
    s.add_argument("batch", type=Path)
    a = p.parse_args()
    return keygen(a.out) if a.cmd == "keygen" else sign(a.key, a.tenant, a.credential, a.batch, a.decision)


if __name__ == "__main__":
    raise SystemExit(main())
