# Fixed HTTP/4 PoC (Python) - Working QUIC client-server communication
# The previous version closed the server connection before handling any streams.
# This version properly accepts bidirectional streams and keeps the server running.

import asyncio
import json
import ssl
import time
import jwt
from aioquic.asyncio import serve, connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration

SHARED_SECRET = "supersecret_poc_key"

########################################################
# Server Implementation
########################################################
class HTTP4ServerProtocol(QuicConnectionProtocol):
    def quic_event_received(self, event):
        from aioquic.quic.events import StreamDataReceived, StreamReset
        print(self, event)
        if isinstance(event, StreamDataReceived):
            data = event.data.decode()
            try:
                intent = json.loads(data)
                print("[server] Received intent:", intent)
            except Exception:
                print("[server] Invalid JSON intent")
                return

            # Process intent
            topic = intent.get("topic", "general")
            max_items = intent.get("constraints", {}).get("max_items", 3)
            items = [{"id": f"{topic}-{i+1}", "title": f"Result {i+1} for {topic}"} for i in range(max_items)]

            payload = {
                "@context": {"title": "http4:Title", "items": "http4:items"},
                "title": f"Results for {topic}",
                "items": items,
                "generated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            }

            # Create JWS attestation
            attestation_claims = {
                "iss": "did:example:server-poc",
                "iat": int(time.time()),
                "payload_hash": jwt.utils.base64url_encode(jwt.utils.force_bytes(json.dumps(payload))).decode()
            }
            jws = jwt.encode(attestation_claims, SHARED_SECRET, algorithm="HS256")

            response = {
                "semantic": payload,
                "attestation": {
                    "alg": "HS256",
                    "jws": jws,
                    "issuer": "did:example:server-poc",
                    "ts": attestation_claims["iat"]
                }
            }

            self._quic.send_stream_data(event.stream_id, json.dumps(response).encode(), end_stream=True)

        elif isinstance(event, StreamReset):
            print("[server] Stream reset")


async def run_server(host="127.0.0.1", port=4433):
    configuration = QuicConfiguration(is_client=False)
    configuration.load_cert_chain(certfile="cert.pem", keyfile="key.pem")

    print(f"[server] Starting on {host}:{port}")
    server = await serve(host, port, configuration=configuration, create_protocol=HTTP4ServerProtocol)
    try:
        await asyncio.Future()
    except asyncio.CancelledError:
        pass
    finally:
        server.close()
        await server.wait_closed()

########################################################
# Client Implementation
########################################################
async def run_client(host="127.0.0.1", port=4433):
    configuration = QuicConfiguration(is_client=True)
    configuration.verify_mode = ssl.CERT_NONE

    async with connect(host, port, configuration=configuration) as client:
        reader, writer = await client.create_stream()

        intent = {
            "action": "fetch",
            "goal": "latest_news",
            "topic": "AI",
            "constraints": {"lang": "en", "max_items": 3}
        }

        print("[client] Sending intent ...")
        writer.write(json.dumps(intent).encode())
        await writer.drain()
        writer.write_eof()

        data = await reader.read()
        response = json.loads(data.decode())

        print("[client] Response received:")
        print(json.dumps(response, indent=2))

        att = response.get("attestation")
        if att:
            jws = att.get("jws")
            claims = jwt.decode(jws, SHARED_SECRET, algorithms=["HS256"], options={"verify_aud": False})
            print("[client] Verified attestation from", claims.get("iss"))

########################################################
# Entrypoint
########################################################
if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "server":
        try:
            print("[server] Starting server...")
            asyncio.run(run_server())
        except KeyboardInterrupt:
            print("[server] Shutdown")
    else:
        asyncio.run(run_client())
