#!/bin/bash
# Setup script for HTTP/4 PoC

set -e

echo "=== HTTP/4 PoC Setup ==="
echo ""

# Check if we're in a virtual environment
if [ -z "$VIRTUAL_ENV" ]; then
    echo "⚠️  Warning: Not in a virtual environment"
    echo "   Consider running: python -m venv venv && source venv/bin/activate"
    echo ""
fi

# Install dependencies
echo "📦 Installing dependencies..."
pip install -q -r requirements.txt
echo "✓ Dependencies installed"
echo ""

# Generate TLS certificate for QUIC
if [ ! -f "cert.pem" ] || [ ! -f "key.pem" ]; then
    echo "🔐 Generating TLS certificate..."
    openssl req -new -x509 -days 365 -nodes -out cert.pem -keyout key.pem -subj "/CN=localhost" 2>/dev/null
    echo "✓ Generated cert.pem and key.pem"
else
    echo "✓ TLS certificate already exists"
fi
echo ""

# Generate Ed25519 keypair
if [ ! -f "ed25519_private.pem" ] || [ ! -f "ed25519_public.pem" ]; then
    echo "🔑 Generating Ed25519 keypair..."
    python keygen.py
    echo "✓ Generated Ed25519 keys"
else
    echo "✓ Ed25519 keypair already exists"
fi
echo ""

echo "✅ Setup complete!"
echo ""
echo "To run the server: python server.py"
echo "To run the client: python server.py client  (or python client.py)"

