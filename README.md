# HTTP/4 PoC (Python)

A tiny prototype demonstrating an "intent" request over QUIC, returning a semantic JSON-LD payload with a JWS attestation.

Components:
- server.py: QUIC server that listens for bidirectional streams. Parses an `intent` JSON and responds with JSON-LD + JWS in the response stream.
- client.py: QUIC client that opens a bidirectional stream, sends an intent, and verifies the JWS attestation.

Quick start (Linux/macOS):
1. Create virtualenv: `python -m venv venv && source venv/bin/activate`
2. Install deps: `pip install -r requirements.txt`
3. Generate keys (example uses a simple HS256 shared secret; for production use asymmetric keys/DIDs): see below.
4. Run server: `python server.py`
5. Run client: `python client.py`

Note: This is a PoC for experimentation. Do not use the HS256 shared-secret mode in production.

## Key Generation Example
For this PoC, we use a simple shared secret for HS256 signing. In a real implementation, you would use asymmetric keys and DIDs.
```bash
openssl req -new -x509 -days 365 -nodes -out cert.pem -keyout key.pem -subj "/CN=localhost"
```

```python server.py```

```python client.py```