"""Exercise issuer/validator cookies and redirects on two local HTTPS servers."""
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
nginx = pathlib.Path(os.environ["BOTFILTER_NGINX"]).resolve()
module = pathlib.Path(os.environ["BOTFILTER_MODULE"]).resolve()
helper = pathlib.Path(os.environ["BOTFILTER_TEST_HELPER"]).resolve()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None

opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
ua = "Firefox/140.0"

def open_url(url, **kwargs):
    headers = kwargs.pop("headers", {})
    headers["User-Agent"] = ua
    headers.setdefault("Accept-Language", "ru-RU")
    headers.setdefault("Sec-Fetch-Mode", "navigate")
    parts = urllib.parse.urlsplit(url)
    if parts.hostname in ("issuer.bf.test", "storage.bf.test"):
        headers["Host"] = parts.netloc
        url = urllib.parse.urlunsplit((parts.scheme, f"localhost:{parts.port}", parts.path, parts.query, parts.fragment))
    return opener.open(urllib.request.Request(url, headers=headers, **kwargs), timeout=5)

with tempfile.TemporaryDirectory(prefix="botfilter-cross-") as temp:
    temp = pathlib.Path(temp)
    (temp / "secret").write_bytes(os.urandom(32))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(temp / "key.pem"), "-out", str(temp / "cert.pem")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    ports = []
    sockets = []
    for _ in range(2):
        sock = socket.socket(); sock.bind(("127.0.0.1", 0)); ports.append(sock.getsockname()[1]); sockets.append(sock)
    for sock in sockets: sock.close()
    issuer = f"https://issuer.bf.test:{ports[0]}"
    storage = f"https://storage.bf.test:{ports[1]}"
    browser_test = os.environ.get("BOTFILTER_BROWSER_TEST") == "1"
    processes = []
    logs = []
    try:
        for index, (mode, public) in enumerate((("issuer", issuer), ("validator", storage))):
            work = temp / mode; work.mkdir(); (work / "logs").mkdir(); (work / "mod").mkdir(); (work / "mod/1").write_text("ok")
            (work / "mod/2").write_text("ok")
            policy = (root / "examples/policy.lua").read_text()
            policy = policy.replace('return function(request)', '''return function(request)
    if request.stage == "request" and request.path == "/captcha-test" then return { action = "challenge", reason = "browser_test" } end
    if request.stage == "request" and request.path == "/mod/2" then return { action = "check", reason = "redirect_test" } end''', 1)
            (work / "policy.lua").write_text(policy)
            source = (root / "examples/botfilter.toml").read_text()
            source = source.replace('monitored_hosts = ["example.test"]', 'monitored_hosts = ["issuer.bf.test", "storage.bf.test"]')
            source = re.sub(r'\n\[\[crawlers\.rules\]\]\nname = "(?:duckduckgo|openai_search|apple|naver|seznam|perplexity_search|claude_search)".*?(?=\n\[\[crawlers\.rules\]\]|\Z)', '', source, flags=re.S)
            for old, new in {
                "policy.lua": work / "policy.lua", "../templates/challenge.html": root / "templates/challenge.html", "../templates/browser-check.html": root / "templates/browser-check.html", "../web/browser-check.js": root / "web/browser-check.js", "../web/obfuscate.mjs": root / "web/obfuscate.mjs",
                "../templates/denied.html": root / "templates/denied.html", "../assets/challenge.js": root / "assets/challenge.js",
                "GeoLite2-Country.mmdb": root / "tests/fixtures/GeoIP2-City-Test.mmdb", "GeoLite2-ASN.mmdb": root / "tests/fixtures/GeoLite2-ASN-Test.mmdb", "secret.key": temp / "secret",
            }.items(): source = source.replace(f'"{old}"', json.dumps(str(new)))
            for old, new in {
                'node_mode = "standalone"': f'node_mode = "{mode}"', 'public_origin = ""': f'public_origin = "{public}"',
                'issuer_origin = ""': f'issuer_origin = "{issuer}"', 'issuer_route_prefix = ""': 'issuer_route_prefix = "/__botfilter"',
                'allowed_return_origins = []': f'allowed_return_origins = ["{storage}"]' if mode == "issuer" else 'allowed_return_origins = []',
                'cookie_domain = ""': 'cookie_domain = "bf.test"',
            }.items(): source = source.replace(old, new)
            if browser_test:
                source = source.replace('monitored_hosts = [', 'monitored_hosts = ["127.0.0.1", ')
            (work / "botfilter.toml").write_text(source)
            pool_directive = "thread_pool botfilter threads=2 max_queue=32;" if mode == "issuer" else ""
            config = f'''
load_module "{module}";
daemon off; master_process on; worker_processes 2;
error_log stderr notice; pid "{work}/nginx.pid";
{pool_directive}
events {{ worker_connections 128; }}
http {{ access_log off; client_body_buffer_size 16k; botfilter_config "{work}/botfilter.toml";
  server {{ listen 127.0.0.1:{ports[index]} ssl; ssl_certificate "{temp}/cert.pem"; ssl_certificate_key "{temp}/key.pem"; root "{work}"; }}
}}
'''
            (work / "nginx.conf").write_text(config)
            output = (work / 'nginx.log').open('wb')
            logs.append(output)
            processes.append(subprocess.Popen([str(nginx), "-p", str(work), "-c", str(work / "nginx.conf")], stderr=output))
        for process, url in zip(processes, (issuer, storage)):
            for _ in range(600):
                try:
                    with open_url(url + "/mod/1") as response: assert response.read() == b"ok"
                    break
                except (OSError, urllib.error.URLError):
                    if process.poll() is not None: raise RuntimeError('NGINX exited while starting')
                    time.sleep(0.05)
            else: raise RuntimeError("nginx did not start")
        with open_url(issuer + "/mod/1") as response:
            assert "Set-Cookie" not in response.headers
        for origin in (issuer, storage):
            try:
                open_url(origin + "/mod/1", headers={"Sec-CH-UA": '"HeadlessChrome";v="140"'})
                raise AssertionError("expected localized denial")
            except urllib.error.HTTPError as error:
                assert error.code == 403
                html = error.read().decode()
                assert len(html.encode()) <= 1024 and 'Пишете бота?' in html
                assert f'href="{issuer}/apis"' in html and 'ScrapingOWDB/MyBot/1' in html
        suspicious = {"Sec-CH-UA": '"Chromium";v="140"'}
        try:
            open_url(storage + "/mod/1?download=1", headers=suspicious)
            raise AssertionError("validator did not redirect to issuer")
        except urllib.error.HTTPError as error:
            assert error.code == 302
            location = error.headers["Location"]
        assert location.startswith(issuer + "/__botfilter/page?")
        with open_url(location) as response:
            html = response.read().decode()
            assert 'data-check="Проверяем браузер"' in html and 'Пишете бота?' in html
            assert '<h1>Требуется JavaScript</h1>' in html and '<title>Требуется JavaScript</title>' in html
            assert '</main><aside' in html and html.index('ScrapingOWDB/MyBot/1') < html.index('<script')
            assert f'href="{issuer}/apis"' in html and len(html.encode()) <= 12 * 1024
        for path in ["/image.webp", "/static/asset", "/mod/1/download", "/api/item"]:
            try:
                open_url(storage + path, headers=suspicious)
                raise AssertionError("resource was allowed")
            except urllib.error.HTTPError as error:
                assert error.code == 403 and "Location" not in error.headers
                assert error.read() == b'{"error":"denied"}'
        with open_url(storage + "/mod/1", headers={"Sec-Fetch-Dest": "image"}) as response:
            assert response.read() == b"ok"
        # A separate automatic flow can finish on the issuer and return directly.
        try:
            open_url(storage + "/mod/2?download=1", headers=suspicious)
            raise AssertionError('expected automatic validation flow')
        except urllib.error.HTTPError as error:
            assert error.code == 302
            auto_location = error.headers['Location']
        with open_url(auto_location) as response:
            auto_page = response.read().decode()
        auto_ticket = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', auto_page).group(1)
        payload = json.dumps({'ticket': auto_ticket, 'signals': {'webdriver': False, 'languages': 2, 'screen_width': 1920, 'screen_height': 1080}}).encode()
        with open_url(issuer + '/__botfilter/browser-check', data=payload, headers={'Content-Type': 'application/json'}) as response:
            assert 'Domain=bf.test' in response.headers['Set-Cookie']
            auto_session = response.headers['Set-Cookie'].split(';', 1)[0]
        assert auto_session.startswith('botfilter=')
        try:
            open_url(auto_location, headers={'Cookie': auto_session})
            raise AssertionError('automatic check did not return to storage')
        except urllib.error.HTTPError as error:
            assert error.code == 302 and error.headers['Location'] == storage + '/mod/2?download=1'
        with open_url(storage + '/mod/2?download=1', headers={**suspicious, 'Cookie': auto_session}) as response:
            assert response.read() == b'ok'
        try:
            open_url(storage + '/mod/2?download=1', headers=suspicious)
            raise AssertionError('expected second validation flow')
        except urllib.error.HTTPError as error:
            assert error.code == 302
            location = error.headers['Location']
        with open_url(location) as response:
            page = response.read().decode()
            assert "Проверяем браузер" in page
        browser_ticket = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', page).group(1)
        unusual_screen = {"webdriver": False, "languages": 2, "screen_width": 1600, "screen_height": 1600}
        payload = json.dumps({"ticket": browser_ticket, "signals": unusual_screen}).encode()
        with open_url(issuer + '/__botfilter/browser-check', data=payload, headers={'Content-Type': 'application/json'}) as response:
            check_cookie = response.headers['Set-Cookie'].split(';', 1)[0]
            assert check_cookie.startswith('botfilter_check=')
        with open_url(location, headers={'Cookie': check_cookie}) as response:
            page = response.read().decode()
            assert 'Проверим, что вы человек' in page
        context = re.search(r'data-flow="([A-Za-z0-9_-]+)"', page)
        assert context
        try:
            open_url(storage + "/mod/1?download=1", data=b"upload", headers=suspicious)
            raise AssertionError("unsafe request bypassed required validation")
        except urllib.error.HTTPError as error:
            assert error.code == 428
            validation = json.load(error)
            assert validation["error"] == "validation_required"
            assert validation["challenge_url"].startswith(issuer + "/__botfilter/page?")
            assert error.headers["Cache-Control"] == "no-store"
        with open_url(validation["challenge_url"]) as response:
            html = response.read().decode()
            assert 'data-check="Проверяем браузер"' in html and 'Пишете бота?' in html
            assert '<h1>Требуется JavaScript</h1>' in html and '<title>Требуется JavaScript</title>' in html
            assert '</main><aside' in html and html.index('ScrapingOWDB/MyBot/1') < html.index('<script')
            assert f'href="{issuer}/apis"' in html and len(html.encode()) <= 12 * 1024
        token = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["return_token"][0]
        challenge_url = issuer + "/__botfilter/challenge?" + urllib.parse.urlencode({"return_token": token})
        signals = {'X-Botfilter-Signals': json.dumps(unusual_screen), 'X-Botfilter-Flow': context.group(1)}
        try:
            open_url(challenge_url, headers=signals.copy())
            raise AssertionError("automatic flow issued a CAPTCHA without escalation")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        for _ in range(100):
            try:
                with open_url(challenge_url, headers={**signals, 'Cookie': check_cookie}) as response: challenge = json.load(response)
                break
            except urllib.error.HTTPError as error:
                if error.code != 503: raise
                time.sleep(0.05)
        else: raise RuntimeError("CAPTCHA pool did not fill")
        with open_url(issuer + '/__botfilter/display',
                      data=json.dumps({'event': 'viewed', 'token': challenge['ticket']}).encode(),
                      headers={'Content-Type': 'application/json'}) as response:
            assert response.status == 204
        assert challenge["return_to"] == storage + "/mod/2?download=1"
        points = json.loads(subprocess.check_output([str(helper), str(temp / "secret")], input=challenge["ticket"].encode()))
        solution = json.loads(subprocess.check_output(["node", str(root / "web/test-solve.mjs")], input=json.dumps(challenge["altcha"]).encode()))
        payload = json.dumps({"ticket": challenge["ticket"], "points": points, "solution": solution, "browser_signals": unusual_screen}).encode()
        with open_url(issuer + "/__botfilter/verify", data=payload, headers={"Content-Type": "application/json"}) as response:
            assert json.load(response)["ok"]
            cookie = response.headers["Set-Cookie"]
            assert "Domain=bf.test" in cookie and "Max-Age" not in cookie
        with open_url(storage + "/mod/2?download=1", headers={**suspicious, "Cookie": cookie.split(';', 1)[0]}) as response:
            assert response.read() == b"ok"
        try:
            open_url(issuer + "/__botfilter/page?return_token=" + token + "A")
            raise AssertionError("modified redirect token was accepted")
        except urllib.error.HTTPError as error: assert error.code == 403
        if browser_test:
            script = subprocess.check_output(["wslpath", "-w", str(pathlib.Path(os.environ.get("BOTFILTER_BROWSER_SCRIPT", root / "web/test_browser.mjs")))], text=True).strip()
            subprocess.run([os.environ.get("BOTFILTER_WINDOWS_NODE", "/mnt/c/Program Files/nodejs/node.exe"), script, *[f"https://127.0.0.1:{port}" for port in ports]], check=True, timeout=60)
        def funnel_events(mode):
            result = []
            for line in (temp / mode / 'nginx.log').read_text(errors='replace').splitlines():
                try: value = json.loads(line)
                except ValueError: continue
                if value.get('event', '').startswith('botfilter.challenge_'): result.append(value)
            return result
        for _ in range(100):
            issued = funnel_events('issuer')
            offered = funnel_events('validator')
            passed = [event for event in issued if event['event'] == 'botfilter.challenge_passed']
            if passed and any(event['event'] == 'botfilter.challenge_offered' and event['flow_id'] == passed[0]['flow_id'] for event in issued): break
            time.sleep(.05)
        assert passed
        flow_id = passed[0]['flow_id']
        assert any(event['event'] == 'botfilter.challenge_offered' and event['flow_id'] == flow_id for event in issued)
        assert any(event['event'] == 'botfilter.challenge_viewed' and event['flow_id'] == flow_id for event in issued)
        assert any(event['event'] == 'botfilter.challenge_issued' and event['flow_id'] == flow_id for event in issued)
        assert all(event['reason'] == passed[0]['reason'] and event['origin_host'] == passed[0]['origin_host'] for event in offered + issued if event.get('flow_id') == flow_id)
        print("Two NGINX servers share sessions, validate redirects, and correlate the challenge outcome")
    finally:
        for process in processes: process.terminate()
        for process in processes:
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired: process.kill(); process.wait(); raise RuntimeError("nginx did not shut down")
        for output in logs: output.close()
        if sys.exc_info()[0]:
            for mode in ('issuer', 'validator'):
                path = temp / mode / 'nginx.log'
                if path.exists(): print(path.read_text(errors='replace'), file=sys.stderr)
