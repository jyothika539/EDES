"""Create admin and operator users in the CORRECT database"""
import lmdb
import json
import os
from werkzeug.security import generate_password_hash
from datetime import datetime

# CORRECT PATH - same as db_utils.py
DB_PATH = './evidence_db'
USERS_DB = b'users'

def create_user(username, password, role):
    os.makedirs(DB_PATH, exist_ok=True)
    env = lmdb.open(DB_PATH, map_size=1024*1024*100, max_dbs=10)
    users_db = env.open_db(USERS_DB)
    
    with env.begin(write=True) as txn:
        user = {
            'username': username,
            'password_hash': generate_password_hash(password),
            'role': role,
            'created_at': datetime.now().isoformat(),
            'active': True
        }
        
        txn.put(username.encode(), json.dumps(user).encode(), db=users_db)
        print(f"Created/Updated user '{username}' with password: {password} (role: {role})")
    
    env.close()

if __name__ == '__main__':
    print(f"Using database: {DB_PATH}")
    create_user('admin', 'admin123', 'admin')
    create_user('operator', 'operator123', 'operator')
    print("\n" + "="*50)
    print("LOGIN CREDENTIALS:")
    print("="*50)
    print("Admin:    admin / admin123")
    print("Operator: operator / operator123")
    print("="*50)
