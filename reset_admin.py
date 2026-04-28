import db_utils
from werkzeug.security import generate_password_hash

def reset_admin():
    username = "admin"
    password = "adminpassword123"
    password_hash = generate_password_hash(password)
    
    env = db_utils.get_env()
    try:
        with env.begin(write=True) as txn:
            users_db = env.open_db(db_utils.USERS_DB, txn=txn)
            
            user_data = {
                'username': username,
                'password_hash': password_hash,
                'role': 'admin',
                'created_at': "2024-01-01T00:00:00",
                'active': True
            }
            
            txn.put(username.encode(), db_utils.json.dumps(user_data).encode(), db=users_db)
            print(f"Password reset for user: {username}")
    finally:
        env.close()

if __name__ == "__main__":
    reset_admin()
