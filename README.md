# HTTP/4 PoC (Python)

A tiny prototype demonstrating an "intent" request over QUIC, returning a semantic JSON-LD payload with a JWS attestation.

Components:
- server.py: QUIC server that listens for bidirectional streams. Parses an `intent` JSON and responds with JSON-LD + JWS in the response stream.
- client.py: QUIC client that opens a bidirectional stream, sends an intent, and verifies the Ed25519 JWS attestation.

Quick start (Linux/macOS):
1. Create virtualenv: `python -m venv venv && source venv/bin/activate`
2. Install deps: `pip install -r requirements.txt`
3. Generate keys and certificates:
   ```bash
   # Generate TLS certificate for QUIC
   openssl req -new -x509 -days 365 -nodes -out cert.pem -keyout key.pem -subj "/CN=localhost"
   
   # Generate Ed25519 keypair for signing
   python keygen.py
   ```
4. Run server: `python server.py`
5. Run client (in another terminal): `python server.py client` or `python client.py`
   - To override the default request payload use `--intent '{"intent": "compute", "params": {"op": "add", "a": 2, "b": 3}}'`
   - Or point at a file via `--intent-file payload.json`

Note: This PoC uses Ed25519 signatures for response attestation. The server signs each response envelope with a private key, and the client verifies it using the public key transmitted in the response.


# 🌐 HTTP/4 — Experimental Next-Generation Protocol (Prototype)

### Overview
**HTTP/4** is an experimental research project that explores what the next generation of the Hypertext Transfer Protocol could look like — designed for the **async, persistent, and event-driven** web.

This project is a **proof of concept** built in Python using `asyncio`, inspired by **HTTP/3 + QUIC**, but simplified to focus on:
- Real-time bidirectional communication
- Structured JSON messaging instead of textual headers
- Persistent, low-latency connections
- Extensibility for AI and decentralized web use cases

---

## ✳️ Core Concepts

| Feature | Description |
|----------|--------------|
| **Persistent Channel** | Keeps a single connection open for continuous message exchange |
| **Async & Event-Driven** | Built with `asyncio`, supports non-blocking concurrent clients |
| **JSON Framing** | Uses newline-delimited JSON (`NDJSON`) for simple message parsing |
| **Bidirectional** | Client and server can both send and receive messages anytime |
| **Extensible** | Can evolve to use QUIC, binary framing, or cryptographic signing |

---

## ⚙️ Architecture

### 🖥️ Server (`server.py`)
- Listens on `127.0.0.1:4433`
- Accepts multiple concurrent clients asynchronously
- Handles structured JSON requests
- Sends JSON responses with status, message, and protocol metadata

### 💻 Client (`client.py`)
- Connects to the HTTP/4 server
- Sends structured intent payloads as JSON
- Receives responses and verifies the embedded Ed25519 signature
- Offers CLI flags to customise the payload (`--intent`, `--intent-file`) and TLS verification

---

## 💡 Example Exchange

**Client → Server**
```json
{"intent": "fetch_news", "params": {"topic": "AI", "max_items": 3}}