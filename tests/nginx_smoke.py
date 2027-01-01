"""Local smoke test; BOTFILTER_NGINX and BOTFILTER_MODULE select matching builds."""
import gzip
import json
import concurrent.futures
import os
import pathlib
import re
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
nginx = pathlib.Path(os.environ["BOTFILTER_NGINX"]).resolve()
module = pathlib.Path(os.environ["BOTFILTER_MODULE"]).resolve()
helper = pathlib.Path(os.environ["BOTFILTER_TEST_HELPER"]).resolve()

with tempfile.TemporaryDirectory(prefix="botfilter-nginx-") as temp:
    temp = pathlib.Path(temp)
    (temp / "logs").mkdir()
    (temp / "secret").write_bytes(os.urandom(32))
    policy = (root / "examples/policy.lua").read_text()
    policy = policy.replace('return function(request)', '''return function(request)
    if request.stage == "request" then request.country = "SG" end''', 1)
    (temp / "policy.lua").write_text(policy)
    browser_source = temp / 'browser-check.js'
    browser_source.write_text((root / 'web/browser-check.js').read_text())
    source = (root / "examples/botfilter.toml").read_text()
    source = source.replace('monitored_hosts = ["example.test"]', 'monitored_hosts = ["127.0.0.1", "localhost"]')
    # This additional website is outside the configured shared cookie domain.
    source = source.replace('cookie_domain = ""', 'cookie_domain = "workshop.example.test"')
    source = re.sub(r'\n\[\[crawlers\.rules\]\]\nname = "(?:duckduckgo|openai_search|apple|naver|seznam|perplexity_search|claude_search)".*?(?=\n\[\[crawlers\.rules\]\]|\Z)', '', source, flags=re.S)
    for old, new in {
        "policy.lua": temp / "policy.lua",
        "../templates/challenge.html": root / "templates/challenge.html", "../templates/browser-check.html": root / "templates/browser-check.html", "../web/browser-check.js": browser_source, "../web/obfuscate.mjs": root / "web/obfuscate.mjs",
        "../templates/denied.html": root / "templates/denied.html",
        "../assets/challenge.js": root / "assets/challenge.js",
        "GeoLite2-Country.mmdb": root / "tests/fixtures/GeoIP2-City-Test.mmdb",
        "GeoLite2-ASN.mmdb": root / "tests/fixtures/GeoLite2-ASN-Test.mmdb",
        "secret.key": temp / "secret",
    }.items():
        source = source.replace(f'"{old}"', json.dumps(str(new)))
    (temp / "botfilter.toml").write_text(source)
    (temp / "apis").write_text("ok")
    (temp / "mod").mkdir()
    (temp / "mod/1").write_text("ok")
    (temp / "mod/2").write_text("ok")
    (temp / "index.html").write_text("ok")
    html = b"<!doctype html><html><head><title>demo</title></head><body>ok</body></html>"
    (temp / "page.html").write_bytes(html)
    (temp / "data.json").write_bytes(b'{"html":"<head>"}')
    (temp / "readme.html").write_bytes(html)
    (temp / "encoded.html").write_bytes(gzip.compress(html))
    (temp / "api").mkdir()
    (temp / "api/page.html").write_bytes(html)
    sub_filter = b"--with-http_sub_module" in subprocess.run([str(nginx), "-V"], capture_output=True).stderr
    injection = f'include "{root / "examples/background.conf"}";' if sub_filter else ""

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    master = os.environ.get("BOTFILTER_TEST_MASTER") == "1"
    config = f'''
load_module "{module}";
daemon off;
master_process {"on" if master else "off"};
worker_processes 2;
error_log "{temp}/test-nginx.log" notice;
pid "{temp}/nginx.pid";
thread_pool botfilter threads=2 max_queue=32;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_buffer_size 16k;
    botfilter_config "{temp}/botfilter.toml";
    server {{ listen 127.0.0.1:{port}; root "{temp}";
        gzip on; gzip_min_length 1;
        {injection}
        location = /readme.html {{ add_header Content-Disposition attachment; }}
        location = /encoded.html {{ add_header Content-Encoding gzip; }}
    }}
}}
'''
    (temp / "nginx.conf").write_text(config)
    missing = config.replace(f'    botfilter_config "{temp}/botfilter.toml";\n', '')
    (temp / "missing.conf").write_text(missing)
    check = subprocess.run([str(nginx), "-t", "-p", str(temp), "-c", str(temp / "missing.conf")], capture_output=True)
    assert check.returncode != 0, "nginx accepted a missing botfilter_config"
    (temp / "bad.toml").write_text(source.replace(str(temp / "secret"), str(temp / "missing-secret")))
    bad = config.replace(str(temp / "botfilter.toml"), str(temp / "bad.toml"))
    (temp / "bad.conf").write_text(bad)
    check = subprocess.run([str(nginx), "-t", "-p", str(temp), "-c", str(temp / "bad.conf")], capture_output=True)
    assert check.returncode != 0, "nginx accepted a missing token secret"
    (temp / "no-pool.conf").write_text(config.replace("thread_pool botfilter threads=2 max_queue=32;", ""))
    check = subprocess.run([str(nginx), "-t", "-p", str(temp), "-c", str(temp / "no-pool.conf")], capture_output=True)
    assert check.returncode != 0, "nginx accepted a missing verification thread pool"
    process = subprocess.Popen([str(nginx), "-p", str(temp), "-c", str(temp / "nginx.conf")], stderr=subprocess.PIPE)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(600):
            try:
                with urllib.request.urlopen(base + "/apis", timeout=0.2) as response:
                    assert response.read() == b"ok"
                    break
            except (OSError, urllib.error.URLError):
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read().decode())
                time.sleep(0.05)
        else:
            raise RuntimeError("nginx did not start")
        with urllib.request.urlopen(base + '/__botfilter/browser-check.js', timeout=2) as response:
            prepared_script = response.read()
        assert prepared_script != browser_source.read_bytes()
        browser_source.write_text('throw new Error("changed source");')
        with urllib.request.urlopen(base + '/__botfilter/browser-check.js', timeout=2) as response:
            assert response.read() == prepared_script
        browser_source.write_text((root / 'web/browser-check.js').read_text())
        def forbidden(req):
            try:
                urllib.request.urlopen(req, timeout=3)
                raise AssertionError("expected refusal")
            except urllib.error.HTTPError as error:
                assert error.code == 403 and not error.headers.get('Set-Cookie'), error.code
                return error.read().decode()

        clean = {"User-Agent": "Chrome/140.0", "Accept-Language": "en", "Sec-Fetch-Mode": "navigate", "Accept": "text/html"}
        for preference, tag, heading in (
            ("ru-RU,en;q=0.5", "ru", "Доступ ограничен"),
            ("en;q=0.3,zh-CN;q=0.9", "zh-Hans", "访问受限"),
            ("fr", "en", "Access denied"),
        ):
            probe = {"User-Agent": "HeadlessChrome/140.0", "Accept-Language": preference}
            page = forbidden(urllib.request.Request(base + "/", headers=probe))
            assert f'lang="{tag}"' in page and heading in page, page
            assert len(page.encode()) <= 400 and "<script" not in page
            assert 'ScrapingOWDB' not in page and '/apis' not in page
        normal = {"webdriver": False, "languages": 2, "screen_width": 1920, "screen_height": 1080}

        def mandatory(path, headers):
            first = forbidden(urllib.request.Request(base + path, headers=headers))
            assert 'data-flow=' not in first and 'data-ticket=' in first
            assert 'ScrapingOWDB' not in first and '/apis' not in first
            assert len(first.encode()) <= 12 * 1024
            ticket = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', first).group(1)
            check = urllib.request.Request(base + "/__botfilter/browser-check",
                data=json.dumps({"ticket": ticket, "signals": normal}).encode(),
                headers={"Content-Type": "application/json", "User-Agent": headers["User-Agent"]})
            with urllib.request.urlopen(check, timeout=3) as response:
                cookie = response.headers["Set-Cookie"].split(";", 1)[0]
                assert cookie.startswith("botfilter_check=") and "HttpOnly" in response.headers["Set-Cookie"]
            assert json.loads(forbidden(check)) == {"error": "denied"}
            page = forbidden(urllib.request.Request(base + path, headers={**headers, "Cookie": cookie}))
            assert "data-flow=" in page and "data-ticket=" not in page
            return page, cookie

        probe = {"User-Agent": "ExampleAgent", "Accept-Language": "zh-CN", "Referer": "https://example.org/"}
        page, _ = mandatory("/", probe)
        assert 'lang="zh-Hans"' in page and 'data-flow=' in page and '请完成验证' in page
        assert '{{' not in page and 'Open Workshop' not in page
        # A regional check must not override a mandatory CAPTCHA.
        mandatory("/mod/1", {"User-Agent": "ExampleAgent"})
        for path in ["/assets/file", "/_app/bundle", "/font.woff2", "/api", "/api/catalog",
                     "/mod/1/download", "/file.zip", "/robots.txt", "/healthz"]:
            assert forbidden(urllib.request.Request(base + path, headers=probe)) == '{"error":"denied"}', path
        for extra in [{"Sec-Fetch-Dest": "image"}, {"Sec-Fetch-Mode": "cors"}]:
            assert forbidden(urllib.request.Request(base + "/mod/1", headers={**probe, **extra})) == '{"error":"denied"}'
        assert forbidden(urllib.request.Request(base + "/mod/1", data=b"body", headers=probe)) == '{"error":"denied"}'
        assert not forbidden(urllib.request.Request(base + "/mod/1", method="HEAD", headers=probe))
        for path in ["/", "/mod/2?build=123"]:
            page = forbidden(urllib.request.Request(base + path, headers=clean))
            assert 'data-check="Checking your browser"' in page and "data-ticket" in page
            assert "<h1>JavaScript required</h1>" in page and "<title>JavaScript required</title>" in page
            referred = {**clean, "Referer": "https://example.org/"}
            with urllib.request.urlopen(urllib.request.Request(base + path, headers=referred), timeout=3) as response:
                assert response.read() == b"ok"
                assert "Set-Cookie" not in response.headers
        if sub_filter:
            def visit(cookie="", **extra):
                headers = {**referred, "Cookie": cookie, **extra}
                return urllib.request.urlopen(urllib.request.Request(base + "/page.html", headers=headers), timeout=3)

            def background():
                with visit(**{"Accept-Encoding": "gzip"}) as response:
                    assert response.headers["Content-Encoding"] == "gzip", response.headers
                    page = gzip.decompress(response.read())
                    assert page.count(b'data-background=') == 1 and b"<title>demo" in page, page[:120]
                    assert "no-store" in response.headers["Cache-Control"]
                    assert "HttpOnly" in response.headers["Set-Cookie"]
                    assert "Domain=" not in response.headers["Set-Cookie"]
                    marker = response.headers["Set-Cookie"].split(";", 1)[0]
                    check_id = re.search(rb'data-background="([A-Za-z0-9_-]+)"', page).group(1).decode()
                    return marker, check_id

            def answer(marker, check_id, width=1920, webdriver=False):
                data = {"id": check_id, "signals": {"webdriver": webdriver, "languages": 2,
                                                     "screen_width": width, "screen_height": 1080}}
                req = urllib.request.Request(base + "/__botfilter/background", data=json.dumps(data).encode(),
                                             headers={"Cookie": marker, "Content-Type": "application/json",
                                                      "Sec-Fetch-Site": "same-origin", "User-Agent": clean["User-Agent"]})
                try:
                    with urllib.request.urlopen(req, timeout=3) as response:
                        assert "Domain=" not in response.headers["Set-Cookie"]
                        return response.status, response.headers["Set-Cookie"].split(";", 1)[0], json.load(response)
                except urllib.error.HTTPError as error:
                    return error.code, (error.headers.get("Set-Cookie") or "").split(";", 1)[0], error.read()

            with urllib.request.urlopen(urllib.request.Request(base + "/api/page.html", headers=referred)) as response:
                assert response.read() == html and "Set-Cookie" not in response.headers
            for path, expected in [("/data.json", b'{"html":"<head>"}'), ("/readme.html", html)]:
                with urllib.request.urlopen(urllib.request.Request(base + path, headers=referred)) as response:
                    assert response.read() == expected and "Set-Cookie" not in response.headers, path
            with urllib.request.urlopen(urllib.request.Request(base + "/encoded.html", headers=referred)) as response:
                assert gzip.decompress(response.read()) == html and "Set-Cookie" not in response.headers
            marker, check_id = background()
            with visit(marker) as response:
                assert check_id.encode() in response.read() and "Set-Cookie" not in response.headers
            assert answer(marker, "wrong-id")[0] == 409
            status, warm, result = answer(marker, check_id)
            assert status == 200 and result == {"ok": True} and warm != marker
            assert answer(marker, check_id)[0] == 409
            with visit(warm) as response:
                assert response.read() == html and "Set-Cookie" not in response.headers
            marker, check_id = background()
            status, escalated, result = answer(marker, check_id, width=1080)
            assert status == 200 and result == {"challenge": True}
            assert "data-flow=" in forbidden(urllib.request.Request(base + "/page.html", headers={**referred, "Cookie": escalated}))
            marker, check_id = background()
            status, blocked, _ = answer(marker, check_id, webdriver=True)
            assert status == 403 and blocked
            assert "data-flow=" not in forbidden(urllib.request.Request(base + "/page.html", headers={**referred, "Cookie": blocked}))
            print("Background checks: gzip HTML, pending reload, API exclusion, pass, replay, CAPTCHA and denial")
            if os.environ.get("BOTFILTER_TIMEOUT_TEST") == "1":
                started = time.time()
                marker, check_id = background()
                time.sleep(260)
                with visit(marker) as response:
                    assert check_id.encode() in response.read() and "Set-Cookie" not in response.headers
                while time.time() < started + 301:
                    time.sleep(1)
                page = forbidden(urllib.request.Request(base + "/page.html", headers={**referred, "Cookie": marker}))
                assert "data-flow=" in page and "data-background=" not in page
                assert answer(marker, check_id)[2] == {"challenge": True}
                print("Background deadline survived reload, refused late pass")

        for headers in [{**clean, "User-Agent": "Mozilla/5.0 HeadlessChrome/140.0"},
                        {**clean, "Sec-CH-UA": '"HeadlessChrome";v="140"'}]:
            for path in ["/", "/mod/1", "/__botfilter/challenge"]:
                page = forbidden(urllib.request.Request(base + path, headers=headers))
                assert "data-ticket" not in page and "data-flow" not in page and "image_data_url" not in page
        request = urllib.request.Request(base + "/mod/2?test=1", headers={**clean, "User-Agent": "Firefox/140.0"})
        try:
            urllib.request.urlopen(request, timeout=2)
            raise AssertionError("expected a challenge")
        except urllib.error.HTTPError as error:
            assert error.code == 403
            page = error.read().decode()
            assert "Checking your browser" in page
        ticket = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', page).group(1)
        payload = json.dumps({"ticket": ticket, "signals": {"webdriver": True, "languages": 2, "screen_width": 1366, "screen_height": 1366}}).encode()
        check = urllib.request.Request(base + "/__botfilter/browser-check", data=payload, headers={"User-Agent": "Firefox/140.0", "Content-Type": "application/json"})
        assert json.loads(forbidden(check)) == {"error": "denied"}
        assert json.loads(forbidden(check)) == {"error": "denied"}
        # A non-automated risk profile can still escalate to a CAPTCHA on a new flow.
        ticket = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', forbidden(request)).group(1)
        payload = json.dumps({"ticket": ticket, "signals": {"webdriver": False, "languages": 2, "screen_width": 1366, "screen_height": 1366}}).encode()
        check = urllib.request.Request(base + "/__botfilter/browser-check", data=payload, headers={"User-Agent": "Firefox/140.0", "Content-Type": "application/json"})
        with urllib.request.urlopen(check, timeout=2) as response:
            result_cookie = response.headers['Set-Cookie']
            assert 'Domain=' not in result_cookie
            assert result_cookie.startswith('botfilter_check=') and 'HttpOnly' in result_cookie
        request.add_header('Cookie', result_cookie.split(';', 1)[0])
        try:
            urllib.request.urlopen(request, timeout=2)
            raise AssertionError('automatic check did not escalate')
        except urllib.error.HTTPError as error:
            assert error.code == 403
            assert 'Verify you’re human' in error.read().decode()
        # A separate benign browser check should continue without a CAPTCHA.
        request = urllib.request.Request(base + '/mod/1?version=3', headers=clean)
        try:
            urllib.request.urlopen(request, timeout=2)
            raise AssertionError('expected automatic check')
        except urllib.error.HTTPError as error:
            assert error.code == 403
            page = error.read().decode()
        ticket = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', page).group(1)
        payload = json.dumps({'ticket': ticket, 'signals': {'webdriver': False, 'languages': 2, 'screen_width': 393, 'screen_height': 895}}).encode()
        check = urllib.request.Request(base + '/__botfilter/browser-check', data=payload, headers={'User-Agent': 'Chrome/140.0', 'Content-Type': 'application/json'})
        with urllib.request.urlopen(check, timeout=2) as response:
            session = response.headers['Set-Cookie']
            assert 'Domain=' not in session
            assert session.startswith('botfilter=') and 'HttpOnly' in session
        request.add_header('Cookie', session.split(';', 1)[0])
        with urllib.request.urlopen(request, timeout=2) as response:
            assert response.read() == b'ok'
        # With a referrer, suspicious requests still follow normal CAPTCHA policy.
        referred = {"Referer": "https://example.org/"}
        request = urllib.request.Request(base + "/mod/1", headers={**referred, "User-Agent": "Chrome/140.0"})
        try:
            urllib.request.urlopen(request, timeout=2)
            raise AssertionError("browser claim without expected request headers was not challenged")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        request = urllib.request.Request(base + "/mod/1", headers={**referred, "User-Agent": "Chrome/140.0", "Accept": "*/*", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none"})
        try:
            urllib.request.urlopen(request, timeout=2)
            raise AssertionError("inconsistent navigation headers were not passed to policy")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        for lang in ['ru','zh','en']:
            for headers in [probe, clean]:
                localized = {**headers, "Accept-Language": lang}
                html = mandatory("/", localized)[0] if headers is probe else forbidden(urllib.request.Request(base + "/", headers=localized))
                assert '<script data-base=' in html and '<script src=' not in html
                assert len(html.encode()) <= 12 * 1024
                print(lang, 'captcha' if 'data-flow' in html else 'browser', len(html.encode()))
        ua = "Firefox/140.0"
        checks = {}
        def new_flow():
            page, cookie = mandatory("/mod/1", {**referred, "User-Agent": ua})
            token = re.search(r'data-flow="([A-Za-z0-9_-]+)"', page).group(1)
            checks[token] = cookie
            return token

        incomplete = {"webdriver": False, "languages": 2}

        def issue(flow, webdriver=False, *, browser=normal):
            signals = json.dumps({**browser, "webdriver": webdriver})
            return urllib.request.Request(base + "/__botfilter/challenge", headers={
                "User-Agent": ua, "Cookie": checks.get(flow, ""), "X-Botfilter-Flow": flow, "X-Botfilter-Signals": signals})

        def get_task():
            request = issue(new_flow())
            for _ in range(100):
                try:
                    with urllib.request.urlopen(request, timeout=2) as response:
                        assert "Set-Cookie" not in response.headers
                        return json.load(response)
                except urllib.error.HTTPError as error:
                    if error.code != 503: raise
                    time.sleep(0.05)
            raise RuntimeError("CAPTCHA pool did not fill")

        test_flow = new_flow()
        without_cookie = issue(test_flow)
        without_cookie.remove_header("Cookie")
        assert json.loads(forbidden(without_cookie)) == {"error": "denied"}
        wrong_cookie = issue(test_flow)
        wrong_cookie.add_header("Cookie", checks[new_flow()])
        assert json.loads(forbidden(wrong_cookie)) == {"error": "denied"}
        denied_flow = new_flow()
        assert json.loads(forbidden(issue(denied_flow, True))) == {"error": "denied"}
        assert json.loads(forbidden(issue(denied_flow))) == {"error": "denied"}
        forbidden(issue(""))
        forbidden(issue(new_flow(), browser=incomplete))
        forbidden(urllib.request.Request(base + "/__botfilter/challenge", headers={
            "User-Agent": ua, "X-Botfilter-Flow": new_flow()}))
        challenge = get_task()
        points = json.loads(subprocess.check_output([str(helper), str(temp / "secret")], input=challenge["ticket"].encode()))
        solution = json.loads(subprocess.check_output(["node", str(root / "web/test-solve.mjs")], input=json.dumps(challenge["altcha"]).encode()))
        def verify(clicks, webdriver=False, *, browser=normal):
            payload = json.dumps({"ticket": challenge["ticket"], "points": clicks, "solution": solution, "browser_signals": {**browser, "webdriver": webdriver}}).encode()
            request = urllib.request.Request(base + "/__botfilter/verify", data=payload, headers={"User-Agent": ua, "Content-Type": "application/json"})
            return urllib.request.urlopen(request, timeout=5)
        try:
            verify(points, browser=incomplete)
            raise AssertionError("CAPTCHA accepted incomplete browser signals")
        except urllib.error.HTTPError as error:
            assert error.code == 403 and "Set-Cookie" not in error.headers
        try:
            verify([{"x": -1, "y": -1}])
            raise AssertionError("incorrect CAPTCHA was accepted")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        try:
            verify(points, webdriver=True)
            raise AssertionError("Lua did not reject the configured automation signal")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        try:
            verify(points)
            raise AssertionError("denied ticket was reusable")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        challenge = get_task()
        points = json.loads(subprocess.check_output([str(helper), str(temp / "secret")], input=challenge["ticket"].encode()))
        solution = json.loads(subprocess.check_output(["node", str(root / "web/test-solve.mjs")], input=json.dumps(challenge["altcha"]).encode()))
        def valid_attempt(_):
            try:
                with verify(points) as response:
                    assert json.load(response)["ok"]
                    return response.headers["Set-Cookie"]
            except urllib.error.HTTPError as error:
                return error.code
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            attempts = list(executor.map(valid_attempt, range(16)))
        cookies = [value for value in attempts if isinstance(value, str)]
        assert len(cookies) == 1, attempts
        assert all(isinstance(value, str) or value in (403, 503) for value in attempts), attempts
        cookie = cookies[0]
        assert 'Domain=' not in cookie
        assert "HttpOnly" in cookie and "Secure" in cookie
        try:
            verify(points)
            raise AssertionError("the same solved challenge was accepted twice")
        except urllib.error.HTTPError as error:
            assert error.code == 403
        if master:
            browser_source.write_text('window.browserCheckReloadTest = true;')
            process.send_signal(signal.SIGHUP)
            for _ in range(600):
                try:
                    with urllib.request.urlopen(base + '/__botfilter/browser-check.js', timeout=2) as response:
                        if response.read() != prepared_script:
                            break
                except OSError:
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError('reload did not prepare new browser script')
            browser_source.write_text((root / 'web/browser-check.js').read_text())
            try:
                verify(points)
                raise AssertionError("reload forgot a solved challenge")
            except urllib.error.HTTPError as error:
                assert error.code == 403
        request = urllib.request.Request(base + "/mod/1", headers={"User-Agent": ua, "Sec-CH-UA": '"Chromium";v="140"', "Cookie": cookie.split(';', 1)[0]})
        with urllib.request.urlopen(request, timeout=2) as response:
            assert response.read() == b"ok"
        def incorrect_attempt(_):
            try:
                verify([{"x": -1, "y": -1}])
                return "unexpected-success"
            except urllib.error.HTTPError as error:
                return error.code
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            results = list(executor.map(incorrect_attempt, range(64)))
        assert all(result in (403, 503) for result in results), results
        raw_body = json.dumps({"ticket": challenge["ticket"], "points": points, "solution": solution}).encode()
        for _ in range(25):
            with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                sock.sendall((f"POST /__botfilter/verify HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {ua}\r\nContent-Type: application/json\r\nContent-Length: {len(raw_body)}\r\n\r\n").encode() + raw_body)
        time.sleep(0.1)
        with urllib.request.urlopen(base + "/apis", timeout=2) as response:
            assert response.read() == b"ok"
        if master:
            process.terminate(); process.wait(timeout=5)
            process = subprocess.Popen([str(nginx), "-p", str(temp), "-c", str(temp / "nginx.conf")], stderr=subprocess.PIPE)
            for _ in range(600):
                try:
                    with urllib.request.urlopen(base + "/apis", timeout=0.2) as response: assert response.read() == b"ok"
                    break
                except (OSError, urllib.error.URLError):
                    if process.poll() is not None: raise RuntimeError(process.stderr.read().decode())
                    time.sleep(0.05)
            else: raise RuntimeError("nginx did not restart")
            try:
                verify(points)
                raise AssertionError("a solved challenge survived a complete restart")
            except urllib.error.HTTPError as error:
                assert error.code == 403
            request = urllib.request.Request(base + "/mod/1", headers={"User-Agent": ua, "Sec-CH-UA": '"Chromium";v="140"', "Cookie": cookie.split(';', 1)[0]})
            with urllib.request.urlopen(request, timeout=2) as response: assert response.read() == b"ok"
        print("NGINX module serves and verifies the challenge and permits the resulting session")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise RuntimeError("nginx did not shut down: " + process.stderr.read().decode())
