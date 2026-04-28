import db_utils
from werkzeug.security import check_password_hash

def test_login():
    username = "admin"
    password = "adminpassword123"
    
    user = db_utils.get_user(username)
    if user:
        result = check_password_hash(user['password_hash'], password)
        print(f"User found: {user['username']}")
        print(f"Password correct: {result}")
    else:
        print("User not found.")

if __name__ == "__main__":
    test_login()
