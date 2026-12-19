"""Loopback-only comparison; requires a release module, matching NGINX and wrk."""
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import time
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
nginx = pathlib.Path(os.environ["BOTFILTER_NGINX"]).resolve()
module = pathlib.Path(os.environ["BOTFILTER_MODULE"]).resolve()

with tempfile.TemporaryDirectory(prefix="botfilter-bench-") as temp:
    temp = pathlib.Path(temp); (temp / "logs").mkdir(); (temp / "bench").write_text("ok")
    (temp / "secret").write_bytes(os.urandom(32))
    source = (root / "examples/botfilter.toml").read_text()
    source = source.replace('monitored_hosts = ["example.test"]', 'monitored_hosts = ["127.0.0.1"]')
    source = re.sub(r'\n\[\[crawlers\.rules\]\]\nname = "(?:duckduckgo|openai_search|apple|naver|seznam|perplexity_search|claude_search)".*?(?=\n\[\[crawlers\.rules\]\]|\Z)', '', source, flags=re.S)
    for old, new in {
        "policy.lua": root / "examples/policy.lua", "../templates/challenge.html": root / "templates/challenge.html", "../templates/browser-check.html": root / "templates/browser-check.html", "../web/browser-check.js": root / "web/browser-check.js", "../web/obfuscate.mjs": root / "web/obfuscate.mjs",
        "../templates/denied.html": root / "templates/denied.html", "../assets/challenge.js": root / "assets/challenge.js",
        "GeoLite2-Country.mmdb": root / "tests/fixtures/GeoIP2-City-Test.mmdb", "GeoLite2-ASN.mmdb": root / "tests/fixtures/GeoLite2-ASN-Test.mmdb", "secret.key": temp / "secret",
    }.items(): source = source.replace(f'"{old}"', json.dumps(str(new)))
    (temp / "botfilter.toml").write_text(source)

    def run(enabled, use_session=False, saved_cookie=None):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]
        load = f'load_module "{module}";' if enabled else ''
        config_line = f'botfilter_config "{temp}/botfilter.toml";' if enabled else ''
        config = f'''{load}
daemon off; master_process off; error_log "{temp}/logs/error.log" error; pid "{temp}/nginx.pid";
thread_pool botfilter threads=2 max_queue=32;
events {{ worker_connections 256; }}
http {{ access_log off; keepalive_requests 1000000; {config_line} server {{ listen 127.0.0.1:{port}; root "{temp}"; }} }}
'''
        (temp / "nginx.conf").write_text(config)
        process = subprocess.Popen([str(nginx), "-p", str(temp), "-c", str(temp / "nginx.conf")], stderr=subprocess.PIPE)
        url = f"http://127.0.0.1:{port}/bench"
        try:
            for _ in range(600):
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "Chrome/140.0", "Accept-Language": "ru", "Sec-Fetch-Mode": "navigate"})
                    with urllib.request.urlopen(req, timeout=.2) as response:
                        assert response.read() == b"ok"
                        issued_cookie = response.headers.get("Set-Cookie")
                    break
                except OSError:
                    if process.poll() is not None: raise RuntimeError(process.stderr.read().decode())
                    time.sleep(.05)
            headers = ["-H", "User-Agent: Chrome/140.0", "-H", "Accept-Language: ru", "-H", "Sec-Fetch-Mode: navigate"]
            cookie = saved_cookie or (issued_cookie.split(';', 1)[0] if issued_cookie else None)
            if use_session:
                assert cookie, "no session cookie"
                headers += ["-H", "Cookie: " + cookie]
            subprocess.run(["wrk", "-t2", "-c32", "-d2s", "--timeout", "5s", *headers, url], stdout=subprocess.DEVNULL, check=True)
            measured = subprocess.run(["wrk", "-t2", "-c32", "-d5s", "--timeout", "5s", "--latency", *headers, url], capture_output=True, text=True, check=True)
            assert "Socket errors" not in measured.stdout and "Non-2xx" not in measured.stdout, measured.stdout
            print(("botfilter" if enabled else "baseline") + (" with session" if use_session else " without session") + "\n" + measured.stdout, flush=True)
            return cookie
        finally:
            process.terminate(); process.wait(timeout=5)

    run(False)
    run(True)
    run(False)
    run(True)
    cookie = run(True, use_session=True)
    run(False, use_session=True, saved_cookie=cookie)
