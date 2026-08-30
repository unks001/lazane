#!/usr/bin/env python3
"""
Upload Endpoint Discovery Tool
--------------------------------
Sends GET/POST requests to common upload paths and reports potential endpoints.
"""

import requests
import sys
import time
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed

# --------------------------------------------
# CONFIGURATION (edit as needed)
# --------------------------------------------
DEFAULT_WORDLIST = [
    "upload", "uploads", "upload.php", "upload.aspx", "upload.asp", "upload.jsp",
    "fileupload", "file-upload", "upload_file", "uploadfile", "upload_form",
    "upload.html", "upload.htm", "upload.do", "upload.cgi", "upload.pl",
    "admin/upload", "user/upload", "api/upload", "api/v1/upload", "v2/upload",
    "ajax/upload", "ckeditor/upload", "elfinder/upload", "editor/upload",
    "media/upload", "images/upload", "profile/upload", "avatar/upload",
    "uploadify", "uploadify.php", "uploader", "uploader.php",
    "upload-image", "upload-image.php", "upload_photo", "upload_pic",
    "upload_profile", "upload_avatar", "upload_logo", "upload_banner",
    "submit", "submit.php", "contact.php", "contact-form", "feedback",
    "upload_document", "document_upload", "file_upload", "upload_attachment",
    "upload/ajax", "uploadify/upload", "uploadify/upload.php",
    "ckfinder/upload", "ckfinder/core/connector/php/connector.php",
    "filemanager/upload", "tinymce/upload", "tinymce/upload.php",
    "summernote/upload", "summernote/upload.php",
    "wp-admin/admin-ajax.php?action=upload",  # WordPress
    "wp-content/plugins/",                    # plugin uploaders often here
    "index.php?route=common/filemanager/upload",
    "index.php?route=product/product/upload",
]

# Request timeout (seconds)
TIMEOUT = 10
# Number of concurrent threads
THREADS = 20
# User-Agent to use
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
# If True, also send a small POST request with a dummy file
TEST_POST = True
# Dummy file content for POST (simple text)
TEST_FILE_CONTENT = b"This is a test file upload discovery."
TEST_FILE_NAME = "test_upload_discovery.txt"
# Show only endpoints that returned a status code in these sets (200, 302, 403, 500, etc.)
SHOW_STATUS_CODES = {200, 201, 202, 204, 301, 302, 303, 307, 308, 401, 403, 405, 500, 501, 502, 503}

# --------------------------------------------
# Helper functions
# --------------------------------------------
def get_session():
    sess = requests.Session()
    sess.headers.update({"User-Agent": USER_AGENT})
    return sess

def test_get(session, url):
    """Send GET request and return (status, reason, content_length) or None on error."""
    try:
        resp = session.get(url, timeout=TIMEOUT, allow_redirects=True)
        return resp.status_code, resp.reason, len(resp.content)
    except requests.exceptions.RequestException:
        return None

def test_post(session, url):
    """Send POST request with a dummy file. Returns status or None."""
    try:
        files = { "file": (TEST_FILE_NAME, TEST_FILE_CONTENT, "text/plain") }
        resp = session.post(url, files=files, timeout=TIMEOUT, allow_redirects=True)
        return resp.status_code, resp.reason, len(resp.content)
    except requests.exceptions.RequestException:
        return  status

def is_interesting(status):
    """Return True if status code is one we care about."""
    return status in SHOW_STATUS_CODES

def discover(base_url, wordlist, test_post_flag, verbose=False):
    base_url = base_url.rstrip('/')
    session = get_session()
    results = []

    def worker(path):
        full_url = urljoin(base_url + '/', path.lstrip('/'))
        get_result = test_get(session, full_url)
        if get_result:
            status, reason, length = get_result
            if is_interesting(status):
                info = {
                    "url": full_url,
                    "method": "GET",
                    "status": status,
                    "reason": reason,
                    "length": length,
                }
                # Optionally test POST on the same endpoint
                if test_post_flag:
                    post_result = test_post(session, full_url)
                    if post_result:
                        pstatus, preason, plength = post_result
                        if is_interesting(pstatus):
                            info["post_status"] = pstatus
                            info["post_reason"] = preason
                            info["post_length"] = plength
                results.append(info)
                if verbose:
                    print(f"[+] {full_url} -> {status} {reason}")
        elif verbose:
            print(f"[-] {full_url} -> failed/timeout")

    with ThreadPoolExecutor(max_workers=THREADS) as executor:
        futures = {executor.submit(worker, path): path for path in wordlist}
        for future in as_completed(futures):
            pass  # exceptions are already caught inside worker

    return results

def print_results(results):
    if not results:
        print("\n[!] No interesting upload endpoints found.")
        return
    print("\n" + "="*80)
    print("POTENTIAL UPLOAD ENDPOINTS")
    print("="*80)
    for r in results:
        print(f"\n📍 {r['url']}")
        print(f"   GET  → {r['status']} {r['reason']} (size: {r['length']} bytes)")
        if "post_status" in r:
            print(f"   POST → {r['post_status']} {r['post_reason']} (size: {r['post_length']} bytes)")
            if r['post_status'] in (200, 201, 202, 204, 302):
                print("   ⚠️  POST accepted – may accept file uploads!")
    print("\n" + "="*80)

# --------------------------------------------
# Main
# --------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Discover file upload endpoints on a target domain.")
    parser.add_argument("target", help="Target base URL (e.g., https://example.com)")
    parser.add_argument("-w", "--wordlist", help="Path to custom wordlist file (one path per line)")
    parser.add_argument("--no-post", action="store_true", help="Disable POST testing")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show all attempts")
    parser.add_argument("-t", "--threads", type=int, default=THREADS, help=f"Number of threads (default: {THREADS})")
    parser.add_argument("--timeout", type=int, default=TIMEOUT, help=f"Request timeout seconds (default: {TIMEOUT})")
    args = parser.parse_args()

    # Set global variables (no 'global' keyword needed at module level)
    THREADS = args.threads
    TIMEOUT = args.timeout

    # Load wordlist
    if args.wordlist:
        try:
            with open(args.wordlist, "r") as f:
                wordlist = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception as e:
            print(f"Error reading wordlist: {e}")
            sys.exit(1)
    else:
        wordlist = DEFAULT_WORDLIST
        print(f"[*] Using built-in wordlist with {len(wordlist)} entries.")

    test_post_flag = not args.no_post
    print(f"[*] Target: {args.target}")
    print(f"[*] Threads: {THREADS}, Timeout: {TIMEOUT}s")
    print(f"[*] POST testing: {'ON' if test_post_flag else 'OFF'}")
    print("[*] Starting discovery...")

    start_time = time.time()
    results = discover(args.target, wordlist, test_post_flag, verbose=args.verbose)
    elapsed = time.time() - start_time

    print_results(results)
    print(f"[*] Completed in {elapsed:.2f} seconds.")
