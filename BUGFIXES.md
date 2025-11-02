# Bug Fixes Summary

## Issues Found and Fixed

### 1. **Command-line Argument Bug** (server.py)
**Problem**: Server was checking for `sys.argv[1] == "server"` but you were running `python server.py client`
**Fix**: Changed logic to check for `"client"` argument, defaulting to server mode when no argument is provided

```python
# Before
if len(sys.argv) > 1 and sys.argv[1] == "server":
    asyncio.run(run_server())
else:
    asyncio.run(run_client())

# After  
if len(sys.argv) > 1 and sys.argv[1] == "client":
    asyncio.run(run_client())
else:
    asyncio.run(run_server())
```

### 2. **Server Stream Handling Conflict** (server.py)
**Problem**: The server had a `stream_created()` method that was never called by aioquic. Only `quic_event_received()` is the proper callback.
**Fix**: Removed the unused `stream_created()` method and kept only the working `quic_event_received()` handler

### 3. **Stream Event Processing Logic** (server.py)
**Problem**: The server was trying to process messages before checking if the stream had ended, which could cause incomplete data to be processed.
**Fix**: Added proper `if event.end_stream:` check before processing the complete message, and added debug logging

### 4. **Client Stream API Usage** (client.py)
**Problem**: 
- Using deprecated `await writer.aclose()` 
- Manually getting stream_id with internal `_quic` API
- Looking for "attestation" field but server sends "proof"
**Fix**: 
- Changed to `writer.write_eof()`
- Use simple `await connection.create_stream()` without manual stream_id
- Updated to match server's response format with "proof" and "envelope"

### 5. **Signature Verification Mismatch** (client.py)
**Problem**: Client was trying to verify JWT/HS256, but server sends Ed25519 signatures
**Fix**: Updated client to properly verify Ed25519 signatures by:
- Reconstructing the signed payload (canonicalized JSON)
- Decoding base64url-encoded signature and public key
- Using Ed25519PublicKey.verify() for cryptographic verification

### 6. **Missing Certificate Files**
**Problem**: Server requires cert.pem, key.pem, ed25519_private.pem, and ed25519_public.pem but they weren't generated
**Fix**: 
- Updated README with clear instructions
- Created `setup.sh` script to automate generation of all required files

### 7. **Intent Format Mismatch**
**Problem**: Client was sending `{"action": "fetch", ...}` but server expected `{"intent": "fetch_news", "params": {...}}`
**Fix**: Updated client to send proper intent format that server can handle

## Files Modified

1. **server.py**
   - Fixed argument parsing (server vs client)
   - Removed unused stream_created method
   - Fixed event handling logic
   - Added debug logging

2. **client.py**
   - Fixed deprecated API calls
   - Updated to Ed25519 signature verification
   - Fixed intent format
   - Added proper error handling

3. **README.md**
   - Updated with correct setup instructions
   - Clarified how to run client with `python server.py client`
   - Added Ed25519 signature explanation

4. **setup.sh** (NEW)
   - Automated setup script
   - Generates all required certificates and keys
   - Checks for virtual environment

## How to Test

1. Run setup:
   ```bash
   ./setup.sh
   ```

2. In terminal 1 (server):
   ```bash
   python server.py
   ```

3. In terminal 2 (client):
   ```bash
   python server.py client
   # or
   python client.py
   ```

You should see:
- Server: `[server] Starting on 127.0.0.1:4433`
- Server: `[server] Received intent: {...}`
- Client: `[client] Sending intent: {...}`
- Client: `[client] ✓ Ed25519 signature verified successfully!`

## Root Cause

The main issue was that the server's `stream_created()` method was never being called because it's not part of the aioquic protocol API. The proper callback is `quic_event_received()` which handles `StreamDataReceived` events. The client couldn't communicate because the server wasn't actually processing any incoming stream data through the correct callback.

