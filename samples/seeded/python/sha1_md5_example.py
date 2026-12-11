import hashlib

def legacy_checksum(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
