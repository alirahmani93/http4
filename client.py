"""HTTP/4 PoC QUIC client."""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import ssl
from pathlib import Path
from typing import Any, Dict, Optional

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4433
DEFAULT_TIMEOUT = 10.0
DEFAULT_INTENT: Dict[str, Any] = {
    "intent": "fetch_news",
    "params": {"topic": "AI", "max_items": 3},
}


def _canonical_bytes(payload: Any) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _urlsafe_b64decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _default_intent_copy() -> Dict[str, Any]:
    return json.loads(json.dumps(DEFAULT_INTENT))


def resolve_intent(
    intent_json: Optional[str] = None,
    intent_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Resolve the intent payload from CLI flags."""

    if intent_json and intent_path:
        raise ValueError("Specify either --intent or --intent-file, not both")

    if intent_path:
        intent_json = intent_path.read_text(encoding="utf-8")

    if intent_json:
        payload = json.loads(intent_json)
        if not isinstance(payload, dict):
            raise ValueError("Intent payload must be a JSON object")
        return payload

    return _default_intent_copy()


def verify_proof(envelope: Dict[str, Any], proof: Dict[str, Any]) -> None:
    if not proof:
        raise ValueError("Missing proof block in response")

    if proof.get("alg") != "Ed25519":
        raise ValueError(f"Unsupported proof algorithm: {proof.get('alg')}")

    sig_encoded = proof.get("sig")
    pub_encoded = proof.get("pub")
    if not sig_encoded or not pub_encoded:
        raise ValueError("Proof must include 'sig' and 'pub' fields")

    signature = _urlsafe_b64decode(sig_encoded)
    public_key_raw = _urlsafe_b64decode(pub_encoded)

    public_key = Ed25519PublicKey.from_public_bytes(public_key_raw)
    public_key.verify(signature, _canonical_bytes(envelope))


async def run_client(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    intent: Optional[Dict[str, Any]] = None,
    verify_certificate: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> None:
    configuration = QuicConfiguration(is_client=True, alpn_protocols=["hq-29"])
    configuration.verify_mode = ssl.CERT_REQUIRED if verify_certificate else ssl.CERT_NONE

    payload = intent or _default_intent_copy()

    try:
        async with connect(host, port, configuration=configuration) as connection:
            reader, writer = await connection.create_stream()

            print("[client] Sending intent:", payload)
            writer.write(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            writer.write_eof()

            data = await asyncio.wait_for(reader.read(), timeout=timeout)
            if not data:
                raise RuntimeError("Server closed stream without data")

            response = json.loads(data.decode("utf-8"))
            print("[client] Received response:")
            print(json.dumps(response, indent=2))

            proof = response.get("proof")
            envelope = response.get("envelope")

            if not isinstance(envelope, dict):
                print("[client] No envelope to verify")
                return

            try:
                verify_proof(envelope, proof or {})
            except InvalidSignature:
                print("[client] ✗ Signature verification failed!")
            except Exception as exc:
                print(f"[client] Error verifying signature: {exc}")
            else:
                print("[client] ✓ Ed25519 signature verified successfully!")
    except (ConnectionError, OSError) as exc:
        raise ConnectionError(
            f"Unable to connect to {host}:{port}. Ensure the HTTP/4 server is running and reachable."
        ) from exc


def _parse_args(argv: Optional[Any] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="HTTP/4 PoC client")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Server host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Server port (default: %(default)s)")
    parser.add_argument("--intent", help="Inline JSON intent payload")
    parser.add_argument("--intent-file", type=Path, help="Path to JSON file containing the intent payload")
    parser.add_argument(
        "--verify-certificate",
        action="store_true",
        help="Enable TLS certificate verification (requires trusted CA)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="Seconds to wait for the server response",
    )

    return parser.parse_args(argv)


async def main(argv: Optional[Any] = None) -> None:
    args = _parse_args(argv)
    intent = resolve_intent(args.intent, args.intent_file)

    await run_client(
        host=args.host,
        port=args.port,
        intent=intent,
        verify_certificate=args.verify_certificate,
        timeout=args.timeout,
    )


if __name__ == "__main__":
    asyncio.run(main())
