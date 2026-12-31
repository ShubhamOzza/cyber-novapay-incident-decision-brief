"""Generate RSA keys of the exhibit's size and measure the PEM files, to test how big the stolen key file is."""
from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def pem_sizes(bits: int, e: int, samples: int) -> dict:
    """Byte sizes of the private key in the two common unencrypted PEM layouts."""
    pkcs8, pkcs1 = [], []
    for _ in range(samples):
        key = rsa.generate_private_key(public_exponent=e, key_size=bits)
        for fmt, store in ((serialization.PrivateFormat.PKCS8, pkcs8),
                           (serialization.PrivateFormat.TraditionalOpenSSL, pkcs1)):
            store.append(len(key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption())))
    return {"pkcs8": pkcs8, "pkcs1": pkcs1}
