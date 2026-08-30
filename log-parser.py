import re
import urllib.parse
import base64
from collections import Counter

class XSSLogDetector:
    def __init__(self, log_file):
        self.log_file = log_file
        self.suspicious_patterns = [
            r'<script',
            r'on\w+=',
            r'alert\s*\(',
            r'eval\s*\(',
            r'document\.cookie',
            r'fetch\s*\(',
            r'%3C',  # URL encoded <
            r'%3E',  # URL encoded >
            r'%2F',  # URL encoded /
            r'%3D',  # URL encoded =
            r'%22',  # URL encoded "
            r'%27',  # URL encoded '
            r'%28',  # URL encoded (
            r'%29',  # URL encoded )
            r'&#x?[0-9A-Fa-f]+;',  # HTML entities
            r'\\u[0-9A-Fa-f]{4}',  # Unicode escapes
            r'String\.fromCharCode',  # JS encoding
            r'atob\s*\(',  # Base64 decode
            r'btoa\s*\(',  # Base64 encode
        ]
    
    def decode_payload(self, payload):
        """Try multiple decodings"""
        decoded = []
        
        # URL decode
        try:
            decoded.append(('URL', urllib.parse.unquote(payload)))
        except:
            pass
        
        # HTML entity decode
        try:
            import html
            decoded.append(('HTML', html.unescape(payload)))
        except:
            pass
        
        # Base64 decode
        try:
            decoded.append(('Base64', base64.b64decode(payload).decode('utf-8')))
        except:
            pass
        
        # Hex decode
        try:
            hex_str = ''.join(chr(int(payload[i:i+2], 16)) for i in range(0, len(payload), 2))
            decoded.append(('Hex', hex_str))
        except:
            pass
        
        return decoded
    
    def analyze_logs(self):
        suspicious_entries = []
        with open(self.log_file, 'r') as f:
            for line in f:
                for pattern in self.suspicious_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # Try to decode the payload
                        decoded = self.decode_payload(line)
                        
                        suspicious_entries.append({
                            'line': line.strip(),
                            'matched_pattern': pattern,
                            'decoded': decoded
                        })
                        break
        
        return suspicious_entries

# Usage
detector = XSSLogDetector('access.log')
results = detector.analyze_logs()
for entry in results:
    print(f"Suspicious entry found:")
    print(f"  Pattern: {entry['matched_pattern']}")
    print(f"  Line: {entry['line']}")
    print(f"  Decoded: {entry['decoded']}")
    print("-" * 50)
