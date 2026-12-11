"""AWS Encryption SDK framed AES-256-GCM; offline raw-AES envelope keys."""
import hashlib
import json
import os
import io
from pathlib import Path
import aws_encryption_sdk
from aws_encryption_sdk.identifiers import CommitmentPolicy, WrappingAlgorithm, EncryptionKeyType, Algorithm
from aws_encryption_sdk.key_providers.raw import RawMasterKeyProvider
from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

CHUNK = 1024 * 1024
ROOT = Path(os.getenv('VAULT_PATH', './data')).resolve()
KEY_ROOT = Path(os.getenv('VAULT_KEYS_PATH', str(ROOT / 'keys'))).resolve()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

def key(name):
    path = KEY_ROOT / name
    if not path.exists():
        raise RuntimeError(f'Missing key {name}. Restore original keys for an existing vault.')
    raw = path.read_bytes()
    if len(raw) != 32:
        raise RuntimeError('Invalid key length')
    return raw

def signer():
    return Ed25519PrivateKey.from_private_bytes(key('signing-v1.key'))

def public_key():
    return signer().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

class LocalProvider(RawMasterKeyProvider):
    provider_id = 'bakarcipher-evidencevault'

    def _get_raw_key(self, key_id):
        if key_id != b'master-v1':
            raise ValueError('Unknown wrapping key version')
        return WrappingKey(wrapping_algorithm=WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING, wrapping_key=key('master-v1.key'), wrapping_key_type=EncryptionKeyType.SYMMETRIC)

def provider():
    p = LocalProvider()
    p.add_master_key(b'master-v1')
    return p

def client():
    return aws_encryption_sdk.EncryptionSDKClient(commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT, max_encrypted_data_keys=1)

class HashingReader:
    def __init__(self, stream, limit):
        self.stream, self.limit, self.total = stream, limit, 0
        self.hashes = {n: hashlib.new(n) for n in ['sha256', 'sha512', 'sha1', 'md5']}

    def read(self, size=-1):
        block = self.stream.read(min(size, CHUNK) if size >= 0 else CHUNK)
        self.total += len(block)
        if self.total > self.limit:
            raise ValueError('File exceeds upload limit or vault quota')
        for h in self.hashes.values():
            h.update(block)
        return block

    def tell(self):
        return self.total

def encrypt(stream, evidence_id, target, limit):
    reader = HashingReader(stream, limit)
    with open(target, 'xb') as out:
        with client().stream(mode='e', source=reader, key_provider=provider(), encryption_context={'evidence_id': evidence_id, 'key_version': 'master-v1'}, frame_length=CHUNK, algorithm=Algorithm.AES_256_GCM_HKDF_SHA512_COMMIT_KEY) as encrypted:
            for block in encrypted:
                out.write(block)
    return 'aws-esdk-header:master-v1', reader.total, {n: h.hexdigest() for n, h in reader.hashes.items()}

def decrypt(evidence):
    with open(ROOT / 'originals' / evidence.id, 'rb') as src:
        decrypted = client().stream(mode='d', source=src, key_provider=provider())
        try:
            if decrypted.header.encryption_context.get('evidence_id') != evidence.id:
                raise ValueError('Authenticated evidence context mismatch')
            yield from decrypted
            decrypted.close()
        except BaseException:
            # SDK close raises again on a rejected/truncated stream; ensure the
            # IOBase is closed without suppressing the authentication exception.
            io.IOBase.close(decrypted)
            raise
