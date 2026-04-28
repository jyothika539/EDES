"""
Cryptographic Utilities for Encrypted Digital Evidence Storage
- AES-256 encryption using Fernet (symmetric encryption)
- SHA-256 hashing for integrity verification
"""

from cryptography.fernet import Fernet
import hashlib
import base64


def generate_encryption_key():
    """Generate a new Fernet encryption key (AES-256)"""
    return Fernet.generate_key()


def encrypt_data(data: bytes, key: bytes) -> bytes:
    """
    Encrypt data using Fernet (AES-256-CBC with HMAC)
    
    Args:
        data: Raw bytes to encrypt
        key: Fernet key (32 bytes base64 encoded)
    
    Returns:
        Encrypted bytes
    """
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(data)
    return encrypted_data


def decrypt_data(encrypted_data: bytes, key: bytes) -> bytes:
    """
    Decrypt data using Fernet (AES-256-CBC with HMAC)
    
    Args:
        encrypted_data: Encrypted bytes
        key: Fernet key used for encryption
    
    Returns:
        Decrypted bytes
    """
    fernet = Fernet(key)
    decrypted_data = fernet.decrypt(encrypted_data)
    return decrypted_data


def compute_sha256_hash(data: bytes) -> str:
    """
    Compute SHA-256 hash of data for integrity verification
    
    Args:
        data: Bytes to hash
    
    Returns:
        Hexadecimal hash string
    """
    sha256_hash = hashlib.sha256(data)
    return sha256_hash.hexdigest()


def verify_integrity(data: bytes, stored_hash: str) -> bool:
    """
    Verify data integrity by comparing computed hash with stored hash
    
    Args:
        data: Bytes to verify
        stored_hash: Previously computed hash to compare against
    
    Returns:
        True if hashes match, False otherwise
    """
    computed_hash = compute_sha256_hash(data)
    return computed_hash == stored_hash


def encrypt_file(file_path: str, key: bytes) -> tuple:
    """
    Encrypt a file and return encrypted content with its hash
    
    Args:
        file_path: Path to the file to encrypt
        key: Fernet encryption key
    
    Returns:
        Tuple of (encrypted_data, sha256_hash)
    """
    with open(file_path, 'rb') as f:
        file_data = f.read()
    
    encrypted_data = encrypt_data(file_data, key)
    file_hash = compute_sha256_hash(encrypted_data)
    
    return encrypted_data, file_hash


def decrypt_file(encrypted_data: bytes, key: bytes) -> bytes:
    """
    Decrypt file data
    
    Args:
        encrypted_data: Encrypted file bytes
        key: Fernet encryption key
    
    Returns:
        Decrypted file bytes
    """
    return decrypt_data(encrypted_data, key)
