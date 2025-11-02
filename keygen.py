"""
Generate Ed25519 keypair for the PoC. Writes `ed25519_private.pem` and `ed25519_public.pem`.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


priv = Ed25519PrivateKey.generate()
priv_pem = priv.private_bytes(
encoding=serialization.Encoding.PEM,
format=serialization.PrivateFormat.PKCS8,
encryption_algorithm=serialization.NoEncryption()
)


pub = priv.public_key()
pub_pem = pub.public_bytes(
encoding=serialization.Encoding.PEM,
format=serialization.PublicFormat.SubjectPublicKeyInfo
)


with open("ed25519_private.pem", "wb") as f:
    f.write(priv_pem)
with open("ed25519_public.pem", "wb") as f:
    f.write(pub_pem)


print("Generated ed25519_private.pem and ed25519_public.pem")