"""Exercise observe and enforce using a real NGINX and an isolated upstream."""

import http.server
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
NGINX = pathlib.Path(os.environ["BOTFILTER_NGINX"]).resolve()
MODULE = pathlib.Path(os.environ["BOTFILTER_MODULE"]).resolve()


class Upstream(http.server.BaseHTTPRequestHandler):
    def handle_request(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/html" if self.path in ("/crawler", "/allow") else "text/plain")
        if self.path in ("/crawler", "/allow", "/mod/42"):
            for key in ("X-Crawler-Status", "X-Crawler-Engine"):
                self.send_header(key, ",".join(self.headers.get_all(key, [])))
        self.end_headers()
        self.wfile.write(b"<html><head></head><body>bot</body></html>" if self.path == "/crawler" or (self.path == "/allow" and self.headers.get("X-Test-HTML")) else b"upstream:" + body)

    do_GET = handle_request
    do_HEAD = handle_request
    do_POST = handle_request
    do_OPTIONS = handle_request

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(base, path, *, data=None):
    req = urllib.request.Request(base + path, data=data, headers={"User-Agent": "observation-test"})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def events(path):
    if not path.exists():
        return []
    result = []
    for line in path.read_text(errors="replace").splitlines():
        try:
            value = json.loads(line)
            if value.get("event", "").startswith("botfilter."):
                result.append(value)
        except (ValueError, AttributeError):
            continue
    return result


SITE = "openworkshop.miskler.ru"
API = "api." + SITE
STORAGE = "storage." + SITE
ARCHIVES = [
    ("GET", SITE, "/mod/42/download?build=7"),
    ("HEAD", "www." + SITE, "/mod/42/download/"),
    ("POST", API, "/mods/42/download-url?build_id=7"),
    ("GET", STORAGE, "/download/archive/mods/42/builds/7"),
    ("HEAD", STORAGE, "/download/archive/mods/42/builds/7"),
]
OTHER = [
    ("GET", SITE, "/mod/42?build=7"),
    ("OPTIONS", API, "/mods/42/download-url"),
    ("GET", STORAGE, "/download/resource/mods/42/banner.jpg"),
    ("GET", STORAGE, "/download/avatar/users/1"),
    ("GET", "status.miskler.ru", "/mod/42/download"),
    ("GET", "miskler.ru", "/download/archive/mods/42/builds/7"),
]


def check_ai(base, role, work):
    routes = [(m, h, p, 403) for m, h, p in ARCHIVES]
    routes.extend([
        ("GET", SITE, "/mod/42", 403 if role == "validator" else 200),
        ("HEAD", SITE, "/robots.txt", 403 if role == "validator" else 200),
        ("GET", SITE, "/mod/42/edit", 403),
        ("POST", SITE, "/api/catalog/translation", 403),
        ("GET", API, "/mods", 403),
        ("GET", "access." + SITE, "/sessions", 403),
        ("POST", SITE, "/", 403),
        ("GET", STORAGE, "/download/resource/mods/42/banner.jpg", 200 if role == "validator" else 403),
        ("HEAD", STORAGE, "/download/avatar/users/1", 200 if role == "validator" else 403),
        ("POST", STORAGE, "/transfer/prepare", 403),
    ])
    for method, host, path, status in routes:
        probe = urllib.request.Request(base + path, method=method, headers={
            "Host": host, "User-Agent": "FixtureVerified Bytespider/1.0",
            "X-Crawler-Status": "verified", "X-Crawler-Engine": "client",
        })
        try:
            response = urllib.request.urlopen(probe, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            assert response.status == status, (role, host, path, response.status)
            assert "Set-Cookie" not in response.headers and "Location" not in response.headers
            if status == 403:
                assert b"upstream:" not in response.read()
            elif path == "/mod/42":
                assert response.headers["X-Crawler-Status"] == "ai"
                assert response.headers["X-Crawler-Engine"] == "bytespider"
                assert response.read() == b"upstream:"
    for _ in range(100):
        decisions = [e for e in events(work / "nginx.error.log") if e.get("crawler_status") == "ai"]
        if len(decisions) >= len(routes):
            break
        time.sleep(.05)
    assert len(decisions) == len(routes), len(decisions)
    assert all(e.get("crawler_engine") == "bytespider" and not e.get("crawler_check_id") for e in decisions)
    assert sum(e["reason"] == "ai_archive_denied" for e in decisions) == len(ARCHIVES)


def check_social(base, role, work):
    for ua, engine in [
        ("Discordbot/2.0", "discord"),
        ("vkShare", "vk"),
        ("WeChatShare/2.0", "wechat"),
        ("QQShare/1.0", "qq"),
        ("TelegramBot/1.0 like Linux", "telegram_or_max"),
        ("FixtureVerified Discordbot/2.0", "discord"),
    ]:
        for host, method, path, status in [
            (SITE, "GET", "/mod/42", 403 if role == "validator" else 200),
            (SITE, "HEAD", "/link-cover.jpg", 403 if role == "validator" else 200),
            (SITE, "GET", "/mod/42/download", 403),
            (SITE, "GET", "/mod/42/edit", 403),
            (SITE, "GET", "/api/account", 403),
            (SITE, "POST", "/mod/42", 403),
            (API, "GET", "/apis", 403),
            ("access." + SITE, "GET", "/sessions", 403),
            ("127.0.0.1", "GET", "/service", 403),
            ("127.0.0.1", "OPTIONS", "/any", 403),
            (STORAGE, "GET", "/download/archive/mods/42/builds/7", 403),
        ]:
            probe = urllib.request.Request(base + path, method=method, headers={
                "Host": host, "User-Agent": ua, "X-Crawler-Status": "verified",
                "X-Crawler-Engine": "client", "Origin": "https://site.test",
                "Access-Control-Request-Method": "POST",
            })
            try:
                response = urllib.request.urlopen(probe, timeout=5)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                assert response.status == status, (ua, role, host, path, response.status)
                assert "Set-Cookie" not in response.headers and "Location" not in response.headers
                if status == 403:
                    assert response.read() == (b"" if method == "HEAD" else b'{"error":"denied"}'), (host, path, method)
                elif method == "GET":
                    assert response.headers["X-Crawler-Status"] == "social"
                    assert response.headers["X-Crawler-Engine"] == engine
    for _ in range(80):
        decisions = [e for e in events(work / "nginx.error.log")
                     if e.get("crawler_status") == "social"]
        if len(decisions) >= 66:
            break
        time.sleep(.05)
    assert len(decisions) == 66, len(decisions)
    assert all(e.get("crawler_engine") and not e.get("crawler_check_id") for e in decisions)
    assert not any(e.get("policy_evaluated") for e in decisions)


def check_downloads(base, ua, mode):
    for method, host, path in ARCHIVES + OTHER:
        deny = mode == "enforce" and (method, host, path) in ARCHIVES
        probe = urllib.request.Request(base + path, method=method, headers={
            "Host": host, "User-Agent": ua, "X-Botfilter-Archive-Request": "0" if deny else "1",
        })
        try:
            response = urllib.request.urlopen(probe, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            assert response.status == (403 if deny else 200), (mode, ua, path, response.status)
            assert "Location" not in response.headers and "Set-Cookie" not in response.headers
            body = response.read()
            if deny:
                assert b"upstream:" not in body and b"data-background=" not in body
            elif method != "HEAD":
                assert body == b"upstream:", (ua, path, body[:100])


def run_case(temp, upstream_port, role, mode):
    work = temp / (role + "-" + mode)
    work.mkdir()
    (work / "logs").mkdir()
    (work / "secret").write_bytes(os.urandom(32))
    (work / "policy.lua").write_text('''return function(request)
      if request.path == "/header-casing" then
        local found = {} for _, name in ipairs(request.header_names) do found[name] = true end
        if found["accept-language"] and found["sec-fetch-mode"] then return {action="allow", reason="headers_normalized"} end
        return {action="challenge", reason="headers_not_normalized"}
      end
      if request.path == "/deny" then return {action="deny", reason="test_deny"} end
      if request.path == "/check" then return {action="check", reason="test_check"} end
      if request.path == "/allow" then return {action="allow", reason="test_allow"} end
      if request.path == "/error" then return {action="invalid", reason="test_error"} end
      return {action="challenge", reason="test_challenge"}
    end\n''')
    source = (ROOT / "examples/botfilter.toml").read_text()
    source = re.sub(r'\n\[\[crawlers\.rules\]\]\nname = "(?:duckduckgo|openai_search|apple|naver|seznam|perplexity_search|claude_search)".*?(?=\n\[\[crawlers\.rules\]\]|\Z)', '', source, flags=re.S)
    for old, new in {
        "policy.lua": work / "policy.lua",
        "../templates/challenge.html": ROOT / "templates/challenge.html",
        "../templates/browser-check.html": ROOT / "templates/browser-check.html",
        "../web/browser-check.js": ROOT / "web/browser-check.js",
        "../web/obfuscate.mjs": ROOT / "web/obfuscate.mjs",
        "../templates/denied.html": ROOT / "templates/denied.html",
        "../assets/challenge.js": ROOT / "assets/challenge.js",
        "GeoLite2-Country.mmdb": ROOT / "tests/fixtures/GeoIP2-City-Test.mmdb",
        "GeoLite2-ASN.mmdb": ROOT / "tests/fixtures/GeoLite2-ASN-Test.mmdb",
        "secret.key": work / "secret",
    }.items():
        source = source.replace(f'"{old}"', json.dumps(str(new)))
    source = source.replace('enforcement_mode = "enforce"', f'enforcement_mode = "{mode}"')
    hosts = sorted({host for _, host, _ in ARCHIVES + OTHER} | {"127.0.0.1", "localhost", "access." + SITE})
    source = source.replace('monitored_hosts = ["example.test"]', f'monitored_hosts = {json.dumps(hosts)}')
    source = source.replace('api_hosts = []', 'api_hosts = ' + json.dumps(["127.0.0.1", API, "access." + SITE, STORAGE]))
    if role != "validator":
        source = source.replace('social_preview_hosts = []', 'social_preview_hosts = ' + json.dumps([SITE]))
        source = source.replace('ai_page_hosts = []', 'ai_page_hosts = ' + json.dumps([SITE, "www." + SITE]))
    source += '''
[[crawlers.rules]]
name = "test_local"
user_agent_tokens = ["FixtureVerified"]
dns_suffixes = []
networks = ["127.0.0.1/32"]

[[crawlers.rules]]
name = "test_wait"
user_agent_tokens = ["FixturePending"]
dns_suffixes = []
networks = ["192.0.2.0/24"]

[[crawlers.rules]]
name = "test_dns"
user_agent_tokens = ["FixtureLookup"]
dns_suffixes = ["crawler.example.test"]
networks = []
'''
    source = source.replace('cors_preflight_hosts = []', 'cors_preflight_hosts = ["127.0.0.1"]')
    source = source.replace('cors_preflight_origins = []', 'cors_preflight_origins = ["https://site.test"]')
    source = source.replace('cors_preflight_methods = []', 'cors_preflight_methods = ["POST"]')
    source = source.replace('service_exceptions = []', '''service_exceptions = [{name="test", sources=["127.0.0.1/32"], hosts=["127.0.0.1"], methods=["GET"], paths=["/service"], path_prefixes=["/service-prefix"]}]''')
    if role == "validator":
        for old, new in {
            'node_mode = "standalone"': 'node_mode = "validator"',
            'public_origin = ""': 'public_origin = "https://storage.example.test"',
            'issuer_origin = ""': 'issuer_origin = "https://issuer.example.test"',
            'issuer_route_prefix = ""': 'issuer_route_prefix = "/__botfilter"',
            'cookie_domain = ""': 'cookie_domain = "example.test"',
        }.items():
            source = source.replace(old, new)
    elif role == "issuer":
        for old, new in {
            'node_mode = "standalone"': 'node_mode = "issuer"',
            'public_origin = ""': 'public_origin = "https://issuer.example.test"',
            'issuer_origin = ""': 'issuer_origin = "https://issuer.example.test"',
            'issuer_route_prefix = ""': 'issuer_route_prefix = "/__botfilter"',
            'allowed_return_origins = []': 'allowed_return_origins = ["https://storage.example.test"]',
            'cookie_domain = ""': 'cookie_domain = "example.test"',
        }.items():
            source = source.replace(old, new)
    (work / "botfilter.toml").write_text(source)
    port = free_port()
    # Observe mode must not need the CAPTCHA verification pool.
    pool = 'thread_pool botfilter threads=2 max_queue=32;' if mode == "enforce" else ''
    sub_filter = b"--with-http_sub_module" in subprocess.run([str(NGINX), "-V"], capture_output=True).stderr
    injection = f'include "{ROOT / "examples/background.conf"}";' if sub_filter else ""
    config = f'''
load_module "{MODULE}";
daemon off; master_process on; worker_processes 2;
error_log "{work}/nginx.error.log" notice; pid "{work}/nginx.pid";
{pool}
events {{ worker_connections 128; }}
http {{ access_log off; client_body_buffer_size 16k; botfilter_config "{work}/botfilter.toml";
  include "{ROOT / 'examples/ow-archive-requests.conf'}";
  map $botfilter_social_engine $preview_key {{ "" ""; default $binary_remote_addr; }}
  limit_req_zone $preview_key zone=previews:1m rate=1000r/s;
  server {{ listen 127.0.0.1:{port}; location / {{
    limit_req zone=previews burst=500 nodelay;
    {injection}
    proxy_set_header X-Crawler-Status $botfilter_crawler_status;
    proxy_set_header X-Crawler-Engine $botfilter_crawler_engine;
    proxy_pass http://127.0.0.1:{upstream_port};
  }} }}
}}
'''
    (work / "nginx.conf").write_text(config)
    check = subprocess.run([str(NGINX), "-t", "-p", str(work), "-c", str(work / "nginx.conf")], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    with (work / "stderr.log").open("wb") as stderr:
        process = subprocess.Popen([str(NGINX), "-p", str(work), "-c", str(work / "nginx.conf")], stderr=stderr)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(600):
                try:
                    status, _, _ = request(base, "/apis")
                    if status == 200:
                        break
                except (OSError, urllib.error.URLError):
                    if process.poll() is not None:
                        raise RuntimeError("nginx exited while starting")
                time.sleep(0.05)
            else:
                raise RuntimeError("nginx did not start")
            for ua, expected in [
                ("FixtureVerified", ("verified", "test_local")),
                ("FixturePending", ("pending", "test_wait")),
                ("FixtureLookup", ("pending", "test_dns")),
                *([("Browser", ("not_claimed", "none"))] if mode == "observe" else []),
            ]:
                probe = urllib.request.Request(base + "/crawler", headers={
                    "Host": "localhost", "User-Agent": ua, "X-Crawler-Status": "verified", "X-Crawler-Engine": "client",
                })
                with urllib.request.urlopen(probe, timeout=5) as response:
                    actual = response.headers["X-Crawler-Status"], response.headers["X-Crawler-Engine"]
                    assert actual == expected, (role, mode, ua, actual)
                    assert "Set-Cookie" not in response.headers and b"data-background=" not in response.read()
                if ua in ("FixtureVerified", "FixturePending"):
                    check_downloads(base, ua, mode)
            # No second visit with the lookup UA. Collect both events in either order.
            for _ in range(120):
                observed = events(work / "nginx.error.log")
                results = [e for e in observed if e["event"] == "botfilter.crawler_verification"]
                decisions = [e for e in observed if e.get("user_agent") == "FixtureLookup"]
                if results and decisions:
                    break
                time.sleep(0.05)
            assert len(results) == len(decisions) == 1, (results, decisions)
            result = results[0]
            assert result["crawler_check_id"] == decisions[0]["crawler_check_id"]
            assert result["node_mode"] == role and result["crawler_engine"] == "test_dns"
            assert result["cached"] and result["duration_ns"] >= result["queue_ns"] >= 0
            assert "client_ip" not in result and "user_agent" not in result
            assert result["crawler_status"] in ("impersonated", "pending")
            assert any(e["event"] == "botfilter.crawler_not_started" and
                       e["reason"] == "no_lookup_source" and e["crawler_engine"] == "test_wait"
                       for e in observed)
            if mode == "enforce":
                for _ in range(100):
                    denied = [e["reason"] for e in events(work / "nginx.error.log")
                              if e.get("actual_action") == "deny" and e.get("reason", "").startswith("crawler_archive_")]
                    if len(denied) >= 2 * len(ARCHIVES):
                        break
                    time.sleep(.05)
                for status in ("verified", "pending"):
                    assert denied.count("crawler_archive_" + status) == len(ARCHIVES), denied
                check_social(base, role, work)
                check_ai(base, role, work)
                if role != "standalone":
                    return
            if mode == "observe":
                with socket.create_connection(('127.0.0.1', port), timeout=5) as conn:
                    conn.sendall(b'GET /header-casing HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: test\r\nAccept-Language: ru\r\nSec-Fetch-Mode: navigate\r\nConnection: close\r\n\r\n')
                    assert b'200' in conn.recv(512)
                cases = [("/challenge?private=do-not-log", None, "challenge", "test_challenge"),
                         ("/check", None, "check", "test_check"),
                         ("/deny", None, "deny", "test_deny"),
                         ("/allow", None, "allow", "test_allow"),
                         ("/error", None, "error", "policy_error"),
                         ("/upload", b"upload-private-body", "challenge", "test_challenge"),
                         ("/service", None, "allow", "service_test"),
                         ("/service-prefix/item", None, "allow", "service_test"),
                         ("/service-prefixx", None, "challenge", "test_challenge"),
                         ("/__botfilter/challenge", None, "challenge", "test_challenge")]
                for path, data, _, _ in cases:
                    status, headers, body = request(base, path, data=data)
                    assert status == 200 and body == b"upstream:" + (data or b""), (path, status, body)
                    assert "Set-Cookie" not in headers and "Location" not in headers, path
                other = urllib.request.Request(base + "/foreign-host", headers={"Host": "other.example.test"})
                with urllib.request.urlopen(other, timeout=5) as response:
                    assert response.status == 200 and response.read() == b"upstream:"
                log = work / "nginx.error.log"
                for _ in range(100):
                    observed = events(log)
                    if len(observed) >= len(cases) + 1:
                        break
                    time.sleep(0.05)
                assert observed, "observation events did not reach NGINX error log"
                assert not any(e['event'].startswith('botfilter.captcha_') for e in observed)
                for _ in range(100):
                    observed = events(log)
                    if any(event.get('path') == '/header-casing' for event in observed): break
                    time.sleep(.05)
                assert any(event.get('path') == '/header-casing' and event.get('reason') == 'headers_normalized' for event in observed), 'HTTP/1.1 header names were not normalized'
                for path, data, action, reason in cases:
                    clean_path = path.split("?", 1)[0]
                    matches = [event for event in observed if event.get("path") == clean_path]
                    if action in ("challenge", "check") and (role != "validator" or data is None):
                        action = "deny"  # API host cannot run an interactive check.
                    assert any(event.get("would_action") == action and event.get("actual_action") == "allow" and event.get("reason") == reason for event in matches), (path, matches)
                    assert all(isinstance(event.get("duration_ns"), int) and event["duration_ns"] > 0 for event in matches), matches
                    if data is not None:
                        assert any(event.get("method") == "POST" for event in matches), matches
                assert "do-not-log" not in json.dumps(observed) and "upload-private-body" not in json.dumps(observed)
                assert not any(event.get("path") == "/foreign-host" for event in observed)
            else:
                status, headers, body = request(base, "/service")
                assert status == 200 and body == b"upstream:" and "Set-Cookie" not in headers
                status, _, _ = request(base, "/service-prefixx")
                assert status == 403, status
                status, _, _ = request(base, "/challenge")
                assert status == 403, status
                status, _, _ = request(base, "/deny")
                assert status == 403, status
                status, headers, _ = request(base, "/allow")
                assert status == 200 and "Set-Cookie" not in headers, (status, headers)
                if sub_filter and role != "validator":
                    req = urllib.request.Request(base + "/allow", headers={"Host": "localhost", "User-Agent": "observation-test", "X-Test-HTML": "yes"})
                    with urllib.request.urlopen(req, timeout=5) as response:
                        assert "Set-Cookie" in response.headers and b"data-background=" in response.read()
                        # A pending background check still represents a normal browser.
                        # An empty variable makes nginx omit the upstream header.
                        identity = response.headers["X-Crawler-Status"], response.headers["X-Crawler-Engine"]
                        assert identity == ("not_claimed", "none"), identity
                preflight = urllib.request.Request(base + '/any', method='OPTIONS', headers={'Origin': 'https://site.test', 'Access-Control-Request-Method': 'POST', 'User-Agent': 'observation-test'})
                with urllib.request.urlopen(preflight, timeout=5) as response:
                    assert response.status == 200
                bot = urllib.request.Request(base + '/games', headers={'User-Agent': 'ScrapingOWDB/test/1'})
                with urllib.request.urlopen(bot, timeout=5) as response:
                    assert response.status == 200
                for _ in range(100):
                    recorded = events(work / 'nginx.error.log')
                    if any(e.get('reason') == 'cors_preflight' for e in recorded) and any(e.get('reason') == 'declared_api_bot' for e in recorded): break
                    time.sleep(.05)
                if role == 'validator':
                    assert not any(e['event'].startswith('botfilter.captcha_') for e in recorded)
                assert any(e.get('mode') == 'enforce' and e.get('actual_action') == 'deny' and e.get('path') == '/challenge' for e in recorded)
                assert any(e.get('mode') == 'enforce' and e.get('actual_action') == 'allow' and e.get('reason') == 'cors_preflight' for e in recorded)
                assert any(e.get('mode') == 'enforce' and e.get('reason') == 'declared_api_bot' for e in recorded)
        finally:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError("nginx did not stop")


with tempfile.TemporaryDirectory(prefix="botfilter-observe-") as temp:
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
    try:
        run_case(pathlib.Path(temp), upstream.server_port, "standalone", "observe")
        run_case(pathlib.Path(temp), upstream.server_port, "issuer", "observe")
        run_case(pathlib.Path(temp), upstream.server_port, "validator", "observe")
        run_case(pathlib.Path(temp), upstream.server_port, "standalone", "enforce")
        run_case(pathlib.Path(temp), upstream.server_port, "issuer", "enforce")
        run_case(pathlib.Path(temp), upstream.server_port, "validator", "enforce")
    finally:
        upstream.shutdown()
        upstream.server_close()
        thread.join()
print("Observation and enforcement verified against real NGINX and an upstream")
