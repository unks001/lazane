import os
import sys
import argparse
import requests

def main():
    parser = argparse.ArgumentParser(description="Upload a file to multiple URLs from urls.txt")
    parser.add_argument("file", nargs="?", help="Path to the file to upload (optional; if omitted, you'll be prompted)")
    args = parser.parse_args()

    # Read URLs from urls.txt
    try:
        with open("urls.txt", "r") as urls_file:
            urls = [line.strip() for line in urls_file if line.strip()]
    except FileNotFoundError:
        print("Error: 'urls.txt' not found.")
        sys.exit(1)

    if not urls:
        print("No URLs found in urls.txt. Please add at least one URL.")
        sys.exit(1)

    # Get target file path
    if args.file:
        target_file = args.file.strip().strip('"')
    else:
        target_file = input("Drag the file here or type the path: ").strip().strip('"')

    if not os.path.exists(target_file):
        print(f"Error: File '{target_file}' does not exist.")
        sys.exit(1)

    # Upload to all URLs
    for url in urls:
        try:
            with open(target_file, "rb") as file_data:
                files = {"file": file_data}
                headers = {"User-Agent": "Mozilla/5.0"}
                response = requests.post(url, files=files, headers=headers, timeout=10)
                if response.status_code == 200:
                    print(f"Successfully uploaded to {url} - Status: {response.status_code}")
                else:
                    print(f"Upload failed to {url} - Status: {response.status_code}")
        except requests.exceptions.Timeout:
            print(f"Timeout error while uploading to {url}")
        except requests.exceptions.ConnectionError:
            print(f"Connection error while uploading to {url}")
        except Exception as e:
            print(f"Unexpected error uploading to {url}: {e}")

if __name__ == "__main__":
    main()
