"""Debug login issue"""
import lmdb
import json
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = './lmdb_data'
USERS_DB = b'users'

def debug_login():
    env = lmdb.open(DB_PATH, max_dbs=10)
    users_db = env.open_db(USERS_DB)
    
    with env.begin() as txn:
        # List all users
        print("=== All users in database ===")
        cursor = txn.cursor(db=users_db)
        for key, value in cursor:
            user = json.loads(value.decode())
            print(f"Username: {user['username']}, Role: {user['role']}")
            
            # Test password
            test_password = 'admin123' if user['role'] == 'admin' else 'operator123'
            if check_password_hash(user['password_hash'], test_password):
                print(f"  -> Password '{test_password}' is CORRECT")
            else:
                print(f"  -> Password '{test_password}' is WRONG")
                print(f"  -> Hash: {user['password_hash'][:50]}...")
    
    env.close()

if __name__ == '__main__':
    debug_login()
