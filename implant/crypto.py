import os
import base64
import json
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey
)
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


def generate_keypair() -> tuple[X25519PrivateKey, bytes]:
  
    private_key = X25519PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return private_key, public_key_bytes


def derive_shared_secret(
    private_key: X25519PrivateKey,
    peer_public_key_bytes: bytes
) -> bytes:
  
    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
    
    # Perform the ECDH exchange — produces 32 bytes of shared material
    raw_shared = private_key.exchange(peer_public_key)
    
    # Derive a proper AES-256 key from the ECDH output using HKDF
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,           # 32 bytes = 256 bits = AES-256
        salt=None,           # In production, use a random salt
        info=b"c2-framework-key-v1",  # Context string
        backend=default_backend()
    ).derive(raw_shared)
    
    return derived_key


def encrypt(plaintext: str, aes_key: bytes) -> dict:
 
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)      # 96-bit nonce as recommended for GCM
    
    # encode to bytes if string
    if isinstance(plaintext, str):
        plaintext = plaintext.encode('utf-8')
    
    # GCM appends a 16-byte authentication tag to the ciphertext
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    return {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }


def decrypt(encrypted_payload: dict, aes_key: bytes) -> str:
   
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(encrypted_payload["nonce"])
    ciphertext = base64.b64decode(encrypted_payload["ciphertext"])
    
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext_bytes.decode('utf-8')