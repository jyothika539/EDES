"""
LMDB Database Utilities for Encrypted Digital Evidence Storage
- Key-value storage operations
- User management
- Evidence metadata storage
- Permissions management
"""

import lmdb
import json
import os
from datetime import datetime

# Database configuration
DB_PATH = './evidence_db'
DB_MAP_SIZE = 1024 * 1024 * 100  # 100MB

# Database names (sub-databases)
USERS_DB = b'users'
EVIDENCE_DB = b'evidence'
KEYS_DB = b'encryption_keys'
PERMISSIONS_DB = b'permissions'
AUDIT_DB = b'audit_logs'
ACCESS_REQUESTS_DB = b'access_requests'


def get_env():
    """Get or create LMDB environment"""
    os.makedirs(DB_PATH, exist_ok=True)
    env = lmdb.open(DB_PATH, map_size=DB_MAP_SIZE, max_dbs=10)
    return env


def init_databases():
    """Initialize all required sub-databases"""
    env = get_env()
    with env.begin(write=True) as txn:
        env.open_db(USERS_DB, txn=txn, create=True)
        env.open_db(EVIDENCE_DB, txn=txn, create=True)
        env.open_db(KEYS_DB, txn=txn, create=True)
        env.open_db(PERMISSIONS_DB, txn=txn, create=True)
        env.open_db(AUDIT_DB, txn=txn, create=True)
        env.open_db(ACCESS_REQUESTS_DB, txn=txn, create=True)
    env.close()


# ==================== USER OPERATIONS ====================

def create_user(username: str, password_hash: str, role: str, **kwargs) -> bool:
    """
    Create a new user in the database
    
    Args:
        username: Unique username
        password_hash: Werkzeug password hash
        role: 'admin' or 'operator'
        **kwargs: Additional user details (full_name, email, phone, etc.)
    
    Returns:
        True if successful, False if user exists
    """
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            users_db = env.open_db(USERS_DB, txn=txn)
            
            # Check if user exists
            if txn.get(username.encode(), db=users_db):
                return False
            
            user_data = {
                'username': username,
                'password_hash': password_hash,
                'role': role,
                'created_at': datetime.now().isoformat(),
                'active': True
            }
            
            # Add additional details
            user_data.update(kwargs)
            
            txn.put(username.encode(), json.dumps(user_data).encode(), db=users_db)
            return True
    finally:
        env.close()


def get_user(username: str) -> dict:
    """Get user by username"""
    env = get_env()
    try:
        with env.begin() as txn:
            users_db = env.open_db(USERS_DB, txn=txn)
            data = txn.get(username.encode(), db=users_db)
            if data:
                return json.loads(data.decode())
            return None
    finally:
        env.close()


def get_all_users() -> list:
    """Get all users"""
    env = get_env()
    users = []
    try:
        with env.begin() as txn:
            users_db = env.open_db(USERS_DB, txn=txn)
            cursor = txn.cursor(db=users_db)
            for key, value in cursor:
                users.append(json.loads(value.decode()))
        return users
    finally:
        env.close()


def get_users_by_role(role: str) -> list:
    """Get all users with a specific role"""
    all_users = get_all_users()
    return [u for u in all_users if u.get('role') == role]


def update_user_password(username: str, new_password_hash: str) -> bool:
    """Update user password by username"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            users_db = env.open_db(USERS_DB, txn=txn)
            data = txn.get(username.encode(), db=users_db)
            if data:
                user = json.loads(data.decode())
                user['password_hash'] = new_password_hash
                user['updated_at'] = datetime.now().isoformat()
                txn.put(username.encode(), json.dumps(user).encode(), db=users_db)
                return True
            return False
    finally:
        env.close()


# ==================== EVIDENCE OPERATIONS ====================

def store_evidence_metadata(evidence_id: str, metadata: dict) -> bool:
    """
    Store evidence metadata in database
    
    Args:
        evidence_id: Unique evidence identifier
        metadata: Dictionary containing evidence details
    
    Returns:
        True if successful
    """
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            evidence_db = env.open_db(EVIDENCE_DB, txn=txn)
            metadata['created_at'] = datetime.now().isoformat()
            txn.put(evidence_id.encode(), json.dumps(metadata).encode(), db=evidence_db)
            return True
    finally:
        env.close()


def get_evidence_metadata(evidence_id: str) -> dict:
    """Get evidence metadata by ID"""
    env = get_env()
    try:
        with env.begin() as txn:
            evidence_db = env.open_db(EVIDENCE_DB, txn=txn)
            data = txn.get(evidence_id.encode(), db=evidence_db)
            if data:
                return json.loads(data.decode())
            return None
    finally:
        env.close()


def get_all_evidence() -> list:
    """Get all evidence metadata"""
    env = get_env()
    evidence_list = []
    try:
        with env.begin() as txn:
            evidence_db = env.open_db(EVIDENCE_DB, txn=txn)
            cursor = txn.cursor(db=evidence_db)
            for key, value in cursor:
                evidence = json.loads(value.decode())
                evidence['id'] = key.decode()
                evidence_list.append(evidence)
        return evidence_list
    finally:
        env.close()


def delete_evidence_metadata(evidence_id: str) -> bool:
    """Delete evidence metadata"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            evidence_db = env.open_db(EVIDENCE_DB, txn=txn)
            return txn.delete(evidence_id.encode(), db=evidence_db)
    finally:
        env.close()


# ==================== ENCRYPTION KEY OPERATIONS ====================

def store_encryption_key(evidence_id: str, key: bytes) -> bool:
    """Store encryption key for evidence"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            keys_db = env.open_db(KEYS_DB, txn=txn)
            txn.put(evidence_id.encode(), key, db=keys_db)
            return True
    finally:
        env.close()


def get_encryption_key(evidence_id: str) -> bytes:
    """Get encryption key for evidence"""
    env = get_env()
    try:
        with env.begin() as txn:
            keys_db = env.open_db(KEYS_DB, txn=txn)
            return txn.get(evidence_id.encode(), db=keys_db)
    finally:
        env.close()


def delete_encryption_key(evidence_id: str) -> bool:
    """Delete encryption key"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            keys_db = env.open_db(KEYS_DB, txn=txn)
            return txn.delete(evidence_id.encode(), db=keys_db)
    finally:
        env.close()


# ==================== PERMISSION OPERATIONS ====================

def grant_permission(evidence_id: str, username: str) -> bool:
    """Grant access permission to a user for specific evidence"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            perm_db = env.open_db(PERMISSIONS_DB, txn=txn)
            
            # Get existing permissions for this evidence
            perm_key = f"evidence:{evidence_id}".encode()
            data = txn.get(perm_key, db=perm_db)
            
            if data:
                permissions = json.loads(data.decode())
            else:
                permissions = {'users': [], 'granted_at': {}}
            
            if username not in permissions['users']:
                permissions['users'].append(username)
                permissions['granted_at'][username] = datetime.now().isoformat()
            
            txn.put(perm_key, json.dumps(permissions).encode(), db=perm_db)
            return True
    finally:
        env.close()


def revoke_permission(evidence_id: str, username: str) -> bool:
    """Revoke access permission from a user"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            perm_db = env.open_db(PERMISSIONS_DB, txn=txn)
            
            perm_key = f"evidence:{evidence_id}".encode()
            data = txn.get(perm_key, db=perm_db)
            
            if data:
                permissions = json.loads(data.decode())
                if username in permissions['users']:
                    permissions['users'].remove(username)
                    if username in permissions['granted_at']:
                        del permissions['granted_at'][username]
                    txn.put(perm_key, json.dumps(permissions).encode(), db=perm_db)
                    return True
            return False
    finally:
        env.close()


def check_permission(evidence_id: str, username: str) -> bool:
    """Check if user has permission to access evidence"""
    env = get_env()
    try:
        with env.begin() as txn:
            perm_db = env.open_db(PERMISSIONS_DB, txn=txn)
            
            perm_key = f"evidence:{evidence_id}".encode()
            data = txn.get(perm_key, db=perm_db)
            
            if data:
                permissions = json.loads(data.decode())
                return username in permissions.get('users', [])
            return False
    finally:
        env.close()


def get_evidence_permissions(evidence_id: str) -> dict:
    """Get all permissions for evidence"""
    env = get_env()
    try:
        with env.begin() as txn:
            perm_db = env.open_db(PERMISSIONS_DB, txn=txn)
            
            perm_key = f"evidence:{evidence_id}".encode()
            data = txn.get(perm_key, db=perm_db)
            
            if data:
                return json.loads(data.decode())
            return {'users': [], 'granted_at': {}}
    finally:
        env.close()


def get_user_accessible_evidence(username: str) -> list:
    """Get all evidence IDs that user has access to"""
    all_evidence = get_all_evidence()
    accessible = []
    for evidence in all_evidence:
        if check_permission(evidence['id'], username):
            accessible.append(evidence)
    return accessible


# ==================== ACCESS REQUEST OPERATIONS ====================

def create_access_request(evidence_id: str, username: str, reason: str) -> bool:
    """Create an access request from operator"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            requests_db = env.open_db(ACCESS_REQUESTS_DB, txn=txn)
            
            request_id = f"{username}:{evidence_id}:{datetime.now().timestamp()}"
            request_data = {
                'evidence_id': evidence_id,
                'username': username,
                'reason': reason,
                'status': 'pending',
                'created_at': datetime.now().isoformat()
            }
            
            txn.put(request_id.encode(), json.dumps(request_data).encode(), db=requests_db)
            return True
    finally:
        env.close()


def get_all_access_requests() -> list:
    """Get all access requests"""
    env = get_env()
    requests = []
    try:
        with env.begin() as txn:
            requests_db = env.open_db(ACCESS_REQUESTS_DB, txn=txn)
            cursor = txn.cursor(db=requests_db)
            for key, value in cursor:
                request = json.loads(value.decode())
                request['id'] = key.decode()
                requests.append(request)
        return requests
    finally:
        env.close()


def get_pending_requests() -> list:
    """Get all pending access requests"""
    all_requests = get_all_access_requests()
    return [r for r in all_requests if r.get('status') == 'pending']


def update_request_status(request_id: str, status: str) -> bool:
    """Update access request status (approved/denied)"""
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            requests_db = env.open_db(ACCESS_REQUESTS_DB, txn=txn)
            
            data = txn.get(request_id.encode(), db=requests_db)
            if data:
                request = json.loads(data.decode())
                request['status'] = status
                request['updated_at'] = datetime.now().isoformat()
                txn.put(request_id.encode(), json.dumps(request).encode(), db=requests_db)
                return True
            return False
    finally:
        env.close()


def get_user_requests(username: str) -> list:
    """Get all requests made by a specific user"""
    all_requests = get_all_access_requests()
    return [r for r in all_requests if r.get('username') == username]


# Initialize databases on import
init_databases()
