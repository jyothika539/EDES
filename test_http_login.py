import urllib.request
import urllib.parse

def test_http_login():
    url = "http://127.0.0.1:5000/login"
    data = urllib.parse.urlencode({
        "username": "admin",
        "password": "adminpassword123"
    }).encode()
    
    req = urllib.request.Request(url, data=data)
    try:
        with urllib.request.urlopen(req) as response:
            html = response.read().decode()
            final_url = response.geturl()
            print(f"Status: {response.getcode()}")
            print(f"URL: {final_url}")
            
            # Extract title
            import re
            title = re.search('<title>(.*?)</title>', html, re.IGNORECASE)
            if title:
                print(f"Title: {title.group(1)}")
            
            if "Admin Dashboard" in html:
                print("Result: Success (Admin Dashboard)")
            elif "Welcome back" in html:
                print("Result: Success (Welcome message)")
            elif "Invalid username" in html:
                print("Result: Failed (Invalid credentials)")
            else:
                print("Result: Unknown. First 200 chars:")
                print(html[:200])
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_http_login()
