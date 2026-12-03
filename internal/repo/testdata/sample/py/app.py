from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
shared = ec.generate_private_key(ec.SECP256R1()).exchange(ec.ECDH(), peer)
ct = key.public_key().encrypt(b"m", padding.OAEP(mgf=None, algorithm=None, label=None))
