"""
QUIC client that connects to the PoC server, sends an intent JSON and verifies the JWS attestation.
"""
import asyncio
import json
import ssl
import jwt
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

SHARED_SECRET = "supersecret_poc_key"

async def run_client(host="127.0.0.1", port=4433):
    configuration = QuicConfiguration(is_client=True)
    # For PoC, do not verify certificate (self-signed); in production verify.
    configuration.verify_mode = ssl.CERT_NONE

    async with connect(host, port, configuration=configuration) as connection:
        # Open a bidirectional stream
        stream_id = connection._quic.get_next_available_stream_id(is_unidirectional=False)
        reader, writer = await connection.create_stream(stream_id=stream_id, is_unidirectional=False)

        intent = {
            "action": "fetch",
            "goal": "latest_news",
            "topic": "AI",
            "constraints": {"lang": "en", "max_items": 3}
        }

        writer.write(json.dumps(intent).encode())
        await writer.drain()
        await writer.aclose()

        data = await reader.read()
        text = data.decode()
        resp = json.loads(text)
        print("[client] Received response")

        att = resp.get("attestation")
        if not att:
            print("No attestation present")
            return

        jws = att.get("jws")
        try:
            claims = jwt.decode(jws, SHARED_SECRET, algorithms=["HS256"], options={"verify_aud": False})
            print("Attestation verified. Issuer:", claims.get("iss"))
            print("Payload hash (base64url):", claims.get("payload_hash"))
        except Exception as exc:
            print("Attestation verification failed:", exc)

if __name__ == "__main__":
    asyncio.run(run_client())
