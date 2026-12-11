from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashes.SHA256()
cipher = Cipher(algorithms.AES(b"0" * 32), modes.GCM(b"1" * 12))
