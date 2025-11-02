"""
HTTP/4 PoC server implementation.

This module exposes a slightly more robust QUIC server than the original
prototype: inputs are validated, responses are deterministically signed, and
runtime configuration is exposed via a small CLI.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import logging
import time
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Dict, Optional

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived, StreamReset
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4433
DEFAULT_CERT = Path("cert.pem")
DEFAULT_KEY = Path("key.pem")
DEFAULT_ED25519_PRIVATE = Path("ed25519_private.pem")
DEFAULT_ED25519_PUBLIC = Path("ed25519_public.pem")


def _urlsafe_b64encode(raw: bytes) -> str:
    """Return urlsafe base64 without padding."""

    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _canonical_bytes(payload: Any) -> bytes:
    """Deterministically encode payload to canonical JSON bytes."""

    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


@dataclass(frozen=True)
class SigningContext:
    """Holds signing material and helper for creating response proofs."""

    private_key: Ed25519PrivateKey
    public_key_b64: str

    def sign(self, envelope: Dict[str, Any]) -> Dict[str, str]:
        signature = self.private_key.sign(_canonical_bytes(envelope))
        return {
            "alg": "Ed25519",
            "sig": _urlsafe_b64encode(signature),
            "pub": self.public_key_b64,
        }


def load_signing_context(
    private_path: Path, public_path: Path
) -> SigningContext:
    """Load and validate the Ed25519 key material used for response signing."""

    try:
        private_bytes = private_path.read_bytes()
    except FileNotFoundError as exc:  # pragma: no cover - CLI feedback
        raise FileNotFoundError(
            f"Missing private key at '{private_path}'. Run setup.sh first."
        ) from exc

    private_key = serialization.load_pem_private_key(private_bytes, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError(
            "Provided private key is not an Ed25519 key. Regenerate via setup.sh."
        )

    try:
        public_bytes = public_path.read_bytes()
    except FileNotFoundError as exc:  # pragma: no cover - CLI feedback
        raise FileNotFoundError(
            f"Missing public key at '{public_path}'. Run setup.sh first."
        ) from exc

    public_key = serialization.load_pem_public_key(public_bytes)
    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return SigningContext(private_key=private_key, public_key_b64=_urlsafe_b64encode(public_raw))


class IntentProcessor:
    """Very small intent router used by the PoC server."""

    def handle(self, message: Dict[str, Any]) -> Dict[str, Any]:
        intent = message.get("intent") or message.get("action") or "echo"

        if intent == "fetch_news":
            return self._fetch_news(message)
        if intent == "compute":
            return self._compute(message)
        return {"ok": True, "echo": message}

    @staticmethod
    def _ensure_dict(payload: Optional[Any], field: str) -> Dict[str, Any]:
        if payload is None:
            return {}
        if not isinstance(payload, dict):
            raise ValueError(f"'{field}' must be a JSON object")
        return payload

    def _fetch_news(self, message: Dict[str, Any]) -> Dict[str, Any]:
        params = self._ensure_dict(message.get("params"), "params")
        topic = str(params.get("topic") or "general")

        raw_max_items = params.get("max_items", 3)
        try:
            max_items = max(1, min(20, int(raw_max_items)))
        except (TypeError, ValueError) as exc:
            raise ValueError("'max_items' must be an integer") from exc

        items = [
            {
                "id": f"{topic}-item-{idx}",
                "title": f"{topic} headline {idx}",
                "summary": f"Short summary for {topic} {idx}",
            }
            for idx in range(1, max_items + 1)
        ]

        return {"type": "news_list", "topic": topic, "items": items}

    def _compute(self, message: Dict[str, Any]) -> Dict[str, Any]:
        params = self._ensure_dict(message.get("params"), "params")

        op = params.get("op")
        if op not in {"add", "subtract", "multiply"}:
            raise ValueError("'op' must be one of: add, subtract, multiply")

        try:
            a = float(params.get("a", 0))
            b = float(params.get("b", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("'a' and 'b' must be numeric") from exc

        if op == "add":
            result = a + b
        elif op == "subtract":
            result = a - b
        else:
            result = a * b

        return {"result": result}


class HTTP4ServerProtocol(QuicConnectionProtocol):
    """QUIC protocol implementation for the HTTP/4 PoC server."""

    def __init__(self, *args, signing: SigningContext, processor: IntentProcessor, **kwargs):
        super().__init__(*args, **kwargs)
        self._signing = signing
        self._processor = processor
        self._buffers: Dict[int, bytes] = {}

    def quic_event_received(self, event: Any) -> None:  # type: ignore[override]
        if isinstance(event, StreamDataReceived):
            buffer = self._buffers.get(event.stream_id, b"") + event.data
            self._buffers[event.stream_id] = buffer

            if not event.end_stream:
                return

            self._buffers.pop(event.stream_id, None)
            self._handle_complete_stream(event.stream_id, buffer)
        elif isinstance(event, StreamReset):
            logging.debug("Stream %d reset by peer", event.stream_id)
            self._buffers.pop(event.stream_id, None)

    def _handle_complete_stream(self, stream_id: int, raw: bytes) -> None:
        try:
            message = json.loads(raw.decode("utf-8"))
            if not isinstance(message, dict):
                raise ValueError("Intent payload must be a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            logging.warning("Invalid request on stream %d: %s", stream_id, exc)
            self._send_json(stream_id, {"error": "invalid_request", "detail": str(exc)})
            return

        logging.info("Received intent on stream %d: %s", stream_id, message)

        try:
            response_payload = self._processor.handle(message)
        except Exception as exc:  # pragma: no cover - defensive logging
            logging.exception("Intent handler failure on stream %d", stream_id)
            self._send_json(stream_id, {"error": "intent_error", "detail": str(exc)})
            return

        envelope = {
            "response": response_payload,
            "meta": {
                "ts": int(time.time()),
                "intent": message.get("intent") or message.get("action") or "echo",
                "request_id": message.get("request_id"),
            },
        }

        proof = self._signing.sign(envelope)
        response = {"envelope": envelope, "proof": proof}

        self._send_json(stream_id, response)
        logging.info("Sent response on stream %d", stream_id)

    def _send_json(self, stream_id: int, payload: Dict[str, Any]) -> None:
        data = _canonical_bytes(payload)
        self._quic.send_stream_data(stream_id, data, end_stream=True)


async def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    certfile: Path = DEFAULT_CERT,
    keyfile: Path = DEFAULT_KEY,
    private_key: Path = DEFAULT_ED25519_PRIVATE,
    public_key: Path = DEFAULT_ED25519_PUBLIC,
) -> None:
    signing = load_signing_context(private_key, public_key)
    processor = IntentProcessor()

    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=["hq-29"],
    )
    configuration.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))

    protocol_factory = partial(
        HTTP4ServerProtocol,
        signing=signing,
        processor=processor,
    )

    logging.info("Starting HTTP/4 server on %s:%s", host, port)
    server = await serve(host, port, configuration=configuration, create_protocol=protocol_factory)

    try:
        await asyncio.Future()
    except asyncio.CancelledError:  # pragma: no cover - graceful shutdown
        pass
    finally:
        server.close()
        await server.wait_closed()


def _parse_args(argv: Optional[Any] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="HTTP/4 PoC QUIC server")
    parser.add_argument("mode", nargs="?", choices=["server", "client"], default="server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default: %(default)s)")
    parser.add_argument("--cert", type=Path, default=DEFAULT_CERT, help="TLS certificate path")
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY, help="TLS private key path")
    parser.add_argument(
        "--ed25519-private", dest="ed_private", type=Path, default=DEFAULT_ED25519_PRIVATE,
        help="Ed25519 private key path"
    )
    parser.add_argument(
        "--ed25519-public", dest="ed_public", type=Path, default=DEFAULT_ED25519_PUBLIC,
        help="Ed25519 public key path"
    )
    parser.add_argument(
        "--intent",
        help="(client mode) Inline JSON intent payload",
    )
    parser.add_argument(
        "--intent-file",
        type=Path,
        help="(client mode) Path to JSON file containing the intent payload",
    )
    parser.add_argument(
        "--verify-certificate",
        action="store_true",
        help="(client mode) Enable TLS certificate verification",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="(client mode) Seconds to wait for the response",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"],
        help="Logging verbosity (default: %(default)s)",
    )

    return parser.parse_args(argv)


def _resolve_intent(args: argparse.Namespace) -> Dict[str, Any]:
    from client import resolve_intent  # Local import to avoid circular dependency at import time

    return resolve_intent(intent_json=args.intent, intent_path=args.intent_file)


async def _run_client_from_server_args(args: argparse.Namespace) -> None:
    from client import run_client

    try:
        intent = _resolve_intent(args)
    except ValueError as exc:  # pragma: no cover - CLI validation
        logging.error("Invalid intent payload: %s", exc)
        raise SystemExit(2) from exc

    await run_client(
        host=args.host,
        port=args.port,
        intent=intent,
        verify_certificate=args.verify_certificate,
        timeout=args.timeout,
    )


async def main(argv: Optional[Any] = None) -> None:
    args = _parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="[%(levelname)s] %(message)s",
    )

    if args.mode == "client":
        await _run_client_from_server_args(args)
        return

    await run_server(
        host=args.host,
        port=args.port,
        certfile=args.cert,
        keyfile=args.key,
        private_key=args.ed_private,
        public_key=args.ed_public,
    )


if __name__ == "__main__":  # pragma: no cover - CLI entrypoint
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logging.info("Server shutdown requested")
