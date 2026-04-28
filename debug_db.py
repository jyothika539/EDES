import db_utils
import json

def debug_db():
    print("--- Users ---")
    users = db_utils.get_all_users()
    for u in users:
        # Don't print full hash for security, just prefix
        print(f"User: {u['username']}, Role: {u['role']}, Hash: {u['password_hash'][:20]}...")

if __name__ == "__main__":
    debug_db()
