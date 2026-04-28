import db_utils
from werkzeug.security import generate_password_hash

def check_users():
    users = db_utils.get_all_users()
    if not users:
        print("No users found in database.")
        # Create a default admin for convenience
        username = "admin"
        password = "adminpassword123"
        password_hash = generate_password_hash(password)
        if db_utils.create_user(username, password_hash, 'admin'):
            print(f"Created default admin - Username: {username}, Password: {password}")
        else:
            print("Failed to create default admin.")
    else:
        for user in users:
            print(f"User: {user['username']}, Role: {user['role']}")

if __name__ == "__main__":
    check_users()
