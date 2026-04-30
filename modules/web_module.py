"""🌐 Passive web CTF helper and payload notebook."""

import base64
import json
import re
import urllib.parse

from modules.base_module import BaseModule
from modules.ctf_patterns import find_patterns
from modules.display import Display


class WebModule(BaseModule):
    name = "Web"
    description = "Passive HTTP recon, JWT decode, web payload hints"

    COMMON_PATHS = [
        "/robots.txt",
        "/sitemap.xml",
        "/.git/HEAD",
        "/admin",
        "/login",
        "/flag",
        "/backup.zip",
        "/index.php~",
    ]

    PAYLOADS = {
        "SQLi": ["' OR '1'='1", "' UNION SELECT NULL--", "admin'--"],
        "XSS": ["<script>alert(1)</script>", "\"><svg/onload=alert(1)>"],
        "SSTI": ["{{7*7}}", "${7*7}", "<%= 7*7 %>"],
        "LFI": ["../../../../etc/passwd", "....//....//etc/passwd"],
        "Command": [";id", "|id", "`id`", "$(id)"],
        "Traversal": ["../", "..%2f", "%2e%2e%2f"],
    }

    def run(self):
        text = self.get_text()
        url = getattr(self.args, "url", None)

        if url:
            Display.subsection("Passive HTTP Recon")
            self._passive_recon(url)

        if text:
            Display.subsection("Token/Text Analysis")
            self._analyze_text(text)

        Display.subsection("Payload Notebook")
        self._payload_notebook()

        if not url and not text:
            Display.info("Use --url for passive recon or -t for token/text analysis")

    def _passive_recon(self, url):
        try:
            import requests
        except ImportError:
            Display.warning("requests is not installed. Run: pip install requests")
            return

        url = self._normalize_url(url)
        try:
            response = requests.get(url, timeout=8, allow_redirects=True)
        except Exception as e:
            Display.error(f"Request failed: {e}")
            return

        Display.result("URL", response.url)
        Display.result("Status", response.status_code, highlight=response.ok)
        for header in ("Server", "X-Powered-By", "Content-Type", "Set-Cookie"):
            if header in response.headers:
                Display.result(header, response.headers[header][:200])

        self._scan_body(response.text)
        self._check_common_paths(response.url, requests)

    def _scan_body(self, body):
        title = re.search(r'<title[^>]*>(.*?)</title>', body, re.I | re.S)
        if title:
            Display.result("Title", re.sub(r'\s+', ' ', title.group(1)).strip()[:160])

        comments = re.findall(r'<!--(.*?)-->', body, re.S)
        for comment in comments[:5]:
            clean = re.sub(r'\s+', ' ', comment).strip()
            Display.found("HTML comment", clean[:220])
            self.add_finding("HTMLComment", clean, score=7)

        for label, match in find_patterns(body, include_hashes=False)[:10]:
            Display.found(label, match)
            self.add_finding(label, match, score=10)

        for token in re.findall(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*', body):
            self._decode_jwt(token)

    def _check_common_paths(self, base_url, requests):
        parsed = urllib.parse.urlparse(base_url)
        root = f"{parsed.scheme}://{parsed.netloc}"
        rows = []
        for path in self.COMMON_PATHS:
            target = urllib.parse.urljoin(root, path)
            try:
                response = requests.get(target, timeout=5, allow_redirects=False)
            except Exception:
                continue
            if response.status_code not in (404, 400):
                rows.append((path, response.status_code, response.headers.get("Content-Type", "")[:40]))
                self._scan_body(response.text[:5000])
        if rows:
            Display.table(["Path", "Status", "Type"], rows)
        else:
            Display.info("No common paths returned interesting status codes")

    def _analyze_text(self, text):
        for token in re.findall(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*', text):
            self._decode_jwt(token)
        for label, match in find_patterns(text, include_hashes=True):
            Display.found(label, match)
            self.add_finding(label, match, score=9)

    def _decode_jwt(self, token):
        parts = token.split(".")
        if len(parts) < 2:
            return
        try:
            header = self._b64url_json(parts[0])
            payload = self._b64url_json(parts[1])
        except Exception:
            return
        Display.found("JWT", token[:120])
        Display.result("JWT header", json.dumps(header, sort_keys=True))
        payload_json = json.dumps(payload, sort_keys=True)
        Display.result("JWT payload", payload_json)
        for label, match in find_patterns(payload_json, include_hashes=False):
            Display.found(label, match)
            self.add_finding(label, match, score=10)
        self.add_finding("JWT", payload, score=8)

    def _b64url_json(self, value):
        padded = value + "=" * (-len(value) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        return json.loads(decoded.decode("utf-8", errors="replace"))

    def _payload_notebook(self):
        for category, payloads in self.PAYLOADS.items():
            Display.result(category, " | ".join(payloads))

    def _normalize_url(self, url):
        if not re.match(r'https?://', url, re.I):
            return "http://" + url
        return url
