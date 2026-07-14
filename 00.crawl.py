import re
import requests as req
from urllib.parse import urljoin, urlparse
import sys
import socket
import ssl
import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║            Web Recon: Initial Enumeration Tool               ║
║  Crawl → Discover → Enumerate → Report                       ║
╚══════════════════════════════════════════════════════════════╝
"""

DEFAULT_CREDS = "wiener:peter"


DIR_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/.git", "/backup/", "/cgi-bin/phpinfo.php",
    "/api", "/api/v1", "/api/v2", "/swagger.json", "/swagger-ui/",
    "/openapi.json", "/.env", "/.htaccess", "/.htpasswd",
    "/admin/", "/graphql", "/graphiql",
    "/debug",
    "/login", "/logout", "/register", "/signup", "/my-account",
    "/checkout",
    "/search", "/filter", "/category", "/feedback",
    "/health",
    "/swagger", "/api-docs",
    "/v3/api-docs", "/.env.bak", "/.env.prod", 
    "/dump", "/phpinfo.php", "/info.php",
    "/api/swagger", "/api/graphql", "/ws",
    "/websocket", "/chat", "/socket", "/live",
]

JS_DANGEROUS_SINKS = [
    ("postMessage(", "DOM XSS — postMessage without origin check"),
    ("window.addEventListener(", "DOM XSS — message listener"),
    ("window.postMessage(", "DOM XSS — cross-origin messaging"),
    ("addEventListener('message'", "DOM XSS — message listener"),
    (".origin", "Origin check — review for bypass"),
    ("eval(", "Dangerous sink — eval()"),
    ("document.write(", "Dangerous sink — document.write()"),
    ("innerHTML", "Dangerous sink — innerHTML"),
    ("outerHTML", "Dangerous sink — outerHTML"),
    ("document.domain", "Domain manipulation"),
    ("location.hash", "DOM XSS source — location.hash"),
    ("location.search", "DOM XSS source — location.search"),
    ("document.cookie", "Cookie access in JS"),
    ("window.location", "DOM XSS source — window.location"),
    ("WebSocket(", "WebSocket connection"),
    ("__proto__", "Prototype pollution potential"),
    ("Object.assign(", "Prototype pollution potential"),
    ("setTimeout(", "Dangerous sink — setTimeout with string"),
    ("setInterval(", "Dangerous sink — setInterval with string"),
    ("new Function(", "Dangerous sink — Function constructor"),
    ("jsonp", "JSONP callback"),
    ("fetch(", "Fetch API call"),
    ("axios", "Axios HTTP call"),
    ("XMLHttpRequest", "XHR call"),
    ("$.ajax", "jQuery ajax call"),
    ("$.get", "jQuery GET call"),
    ("$.post", "jQuery POST call"),
]


def phase_banner_start(title):
    print(f"═══════════════════════════════ {title} ═══════════════════════════════")


def print_red(text):
    print(f"\033[31m{text}\033[0m")

def tree(title):
    print(f"\t└─── {title}")
def brute_directory(url):
    phase_banner_start("Directory Discovery")
    def probe(path):
        try:
            res = req.get(url + path, timeout=5)
            if res.status_code in (200, 301, 302, 403, 401, 405, 500):
                return f"{path:<60} {res.status_code}"
        except:
            pass
        return None
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {pool.submit(probe, p): p for p in DIR_PATHS}
        for f in as_completed(futures):
            result = f.result()
            if result:
                print_red(result)

def check_connetion(url):
    phase_banner_start("Check Connection")
    try:
        res = req.get(url, timeout=5)
        if res.status_code == 200:
            print("Connetion Success")
            print(f"Status: {res.status_code}")
            return res
    except req.exceptions.ConnectTimeout:
        print("Connectiprint(res_base_line)on Timeout")
        sys.exit()

def check_headers(response):
    phase_banner_start("Check Headers")
    for header, value in response.headers.items():
        if "X-Cache" in header:
            print_red(f"{header}: {value}")
            continue
        print(f"{header}: {value}")

def testing_defult_credential(url):
    phase_banner_start("Default Credential Login")
    s = req.Session()
    r = s.get(url + "/my-account", allow_redirects=False)

    if r.status_code == 200:
        print("Already logged in (session active)")
        print_red(f"Default credential work: {DEFAULT_CREDS}")
        return

    if r.status_code == 302:
        location = r.headers.get("Location", "")
        print(f"/my-account{'':>44} {r.status_code} → {location}")

    login_res = s.get(url + "/login")
    if login_res.status_code != 200:
        print(f"/login not accessible ({login_res.status_code})")
        return

    csrf_match = re.search(r'name=["\']csrf["\s]+value=["\']([^"\']+)["\']', login_res.text)
    if not csrf_match:
        csrf_match = re.search(r'value=["\']([^"\']+)["\'][^>]*name=["\']csrf["\']', login_res.text)
    csrf_token = csrf_match.group(1) if csrf_match else ""
    username, password = DEFAULT_CREDS.split(":")
    data = {"csrf": csrf_token, "username": username, "password": password}
    r = s.post(url + "/login", data, allow_redirects=False)

    if r.status_code == 302:
        print_red(f"Default credential work: {DEFAULT_CREDS}")
        check_headers(r)
        verify = s.get(url + "/my-account", allow_redirects=False)
        if verify.status_code == 200:
            print("Session verified — /my-account accessible")
        else:
            print(f"Session issue — /my-account returned {verify.status_code}")
    else:
        print(f"Default credential not work: {DEFAULT_CREDS}")

def testing_http_smuggling(url):
    phase_banner_start("HTTP Smuggling")
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_ssl = parsed.scheme == "https"

    def send_raw(raw):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(8)
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.connect((host, port))
        sock.sendall(raw)
        try:
            sock.recv(4096)
            return False
        except socket.timeout:
            return True
        finally:
            sock.close()

    method_1 = (
        "POST / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 6\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "3\r\n"
        "abc\r\n"
        "X\r\n"
    ).encode()

    method_2 = (
        "POST / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 6\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n"
        "\r\n"
        "X"
    ).encode()

    if send_raw(method_1):
        print_red("HTTP Smuggling CL.TE")
    else:
        print("CL.TE: OK")
    if send_raw(method_2):
        print_red("HTTP Smuggling TE.CL")
    else:
        print("TE.CL: OK")

def parent_links(response):
    src_links    = re.findall(r'<(?:img|script|iframe|source|video|audio|embed)[^>]+(?:src|data-src)=["\']([^"\']+)["\']', response)
    href_links   = re.findall(r'href="([^"]+)"', response)
    action_links = re.findall(r'action="([^"]+)"', response)
    return src_links + href_links + action_links
def chile_links(url):
    response = req.get(url).text
    src_links    = re.findall(r'<(?:img|script|iframe|source|video|audio|embed)[^>]+(?:src|data-src)=["\']([^"\']+)["\']', response)
    href_links   = re.findall(r'href="([^"]+)"', response)
    action_links = re.findall(r'action="([^"]+)"', response)
    return src_links + href_links + action_links
def extrat_links(url, response):
    response = response.text
    phase_banner_start("Extract Links")
    paths = parent_links(response)
    links = sorted(set(urljoin(url, path) for path in paths))
    for link in links:
        print(f"[+] {link}")
    img_exts = (".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".bmp", ".ico")
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {}
        for l in links:
            if urlparse(l).path.lower().endswith(img_exts):
                continue
            futures[pool.submit(chile_links, l)] = l
        for f in as_completed(futures):
            link = futures[f]
            try:
                children = f.result()
                if children:
                    print(f"  {link}")
                    for c in sorted(set(children)):
                        tree(c)
            except:
                pass


def check_json_dom_xss(res):
    phase_banner_start("JSON / DOM XSS Check")
    if res is None:
        return
    html = res.text
    found = False

    # Embedded JSON in script tags
    for m in re.finditer(r'<script[^>]*type=["\']application/json["\'][^>]*>(.*?)</script>', html, re.I | re.S):
        try:
            data = json.loads(m.group(1))
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(v, str) and re.search(r'[<>"\']', v):
                        print_red(f"  Unsafe JSON value in '{k}': {v[:80]}")
                        found = True
        except json.JSONDecodeError:
            pass

    # Dangerous sinks in inline scripts
    found_labels = set()
    for m in re.finditer(r'<script[^>]*>(.*?)</script>', html, re.I | re.S):
        code = m.group(1)
        for pat, label in JS_DANGEROUS_SINKS:
            if pat in code and label not in found_labels:
                print_red(f"  {label} in inline script")
                found_labels.add(label)
                found = True

    # JSONP callbacks
    for m in re.finditer(r'(?:callback|jsonp|jsoncallback)=([a-zA-Z_]\w*)', html, re.I):
        print_red(f"  JSONP callback param: {m.group(0)}")
        found = True

    if not found:
        print("  No JSON / DOM XSS indicators found")

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="Web Recon: Initial Enumeration Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="Target URL (e.g. https://target.example.com)")

    args = parser.parse_args()
    url = args.target
    url = url[:-1] if url[-1:] == "/" else url
    res_base_line = check_connetion(url)
    check_headers(res_base_line)
    check_json_dom_xss(res_base_line)
    brute_directory(url)
    testing_defult_credential(url)
    extrat_links(url, res_base_line)
    testing_http_smuggling(url)

if __name__ == "__main__":
    main()