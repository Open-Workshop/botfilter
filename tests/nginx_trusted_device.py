"""Exercise the trusted device decision through real NGINX TLS verification."""
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
nginx = pathlib.Path(os.environ["BOTFILTER_NGINX"]).resolve()
module = pathlib.Path(os.environ["BOTFILTER_MODULE"]).resolve()


def openssl(*args):
    return subprocess.check_output(["openssl", *map(str, args)], stderr=subprocess.DEVNULL)


with tempfile.TemporaryDirectory(prefix="botfilter-device-") as directory:
    work = pathlib.Path(directory)
    (work / "logs").mkdir()
    (work / "mod").mkdir()
    (work / "mod/1").write_text("ok")
    (work / "secret").write_bytes(os.urandom(32))
    for name in ("trusted", "other", "server"):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN={name}", "-keyout", work / f"{name}.key", "-out", work / f"{name}.crt")
    fingerprint = openssl("x509", "-in", work / "trusted.crt", "-noout", "-fingerprint", "-sha1").decode().strip().split("=", 1)[1].replace(":", "").lower()
    (work / "client-ca.pem").write_bytes((work / "trusted.crt").read_bytes() + (work / "other.crt").read_bytes())
    source = (root / "examples/botfilter.toml").read_text()
    source = source.replace('monitored_hosts = ["example.test"]', 'monitored_hosts = ["localhost"]')
    source = re.sub(r'\n\[\[crawlers\.rules\]\]\nname = "(?:duckduckgo|openai_search|apple|naver|seznam|perplexity_search|claude_search)".*?(?=\n\[\[crawlers\.rules\]\]|\Z)', '', source, flags=re.S)
    for old, new in {
        "policy.lua": root / "examples/policy.lua", "../templates/challenge.html": root / "templates/challenge.html", "../templates/browser-check.html": root / "templates/browser-check.html", "../web/browser-check.js": root / "web/browser-check.js", "../web/obfuscate.mjs": root / "web/obfuscate.mjs",
        "../templates/denied.html": root / "templates/denied.html", "../assets/challenge.js": root / "assets/challenge.js",
        "GeoLite2-Country.mmdb": root / "tests/fixtures/GeoIP2-City-Test.mmdb",
        "GeoLite2-ASN.mmdb": root / "tests/fixtures/GeoLite2-ASN-Test.mmdb", "secret.key": work / "secret",
    }.items():
        source = source.replace(f'"{old}"', json.dumps(str(new)))
    (work / "botfilter.toml").write_text(source)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    (work / "nginx.conf").write_text(f'''
load_module "{module}";
daemon off; master_process on; worker_processes 1;
error_log stderr notice; pid "{work}/nginx.pid";
thread_pool botfilter threads=2 max_queue=32;
events {{ worker_connections 128; }}
http {{
  access_log off; botfilter_config "{work}/botfilter.toml";
  map "$ssl_client_verify:$ssl_client_fingerprint" $botfilter_trusted_device {{ default 0; "~^SUCCESS:{fingerprint}$" 1; }}
  server {{ listen 127.0.0.1:{port} ssl; root "{work}";
    ssl_certificate "{work}/server.crt"; ssl_certificate_key "{work}/server.key";
    ssl_client_certificate "{work}/client-ca.pem"; ssl_verify_client optional;
  }}
}}
''')
    log = (work / "nginx.log").open("wb")
    process = subprocess.Popen([str(nginx), "-p", str(work), "-c", str(work / "nginx.conf")], stderr=log)
    try:
        def request(client=None, headers=None):
            context = ssl._create_unverified_context()
            if client:
                context.load_cert_chain(work / f"{client}.crt", work / f"{client}.key")
            req = urllib.request.Request(f"https://localhost:{port}/mod/1", headers={"User-Agent": "Chrome/140.0", **(headers or {})})
            try:
                with urllib.request.urlopen(req, context=context, timeout=3) as response:
                    return response.status
            except urllib.error.HTTPError as error:
                return error.code
        for _ in range(600):
            try:
                assert request() == 403
                break
            except urllib.error.URLError:
                if process.poll() is not None:
                    log.flush()
                    raise RuntimeError((work / "nginx.log").read_text())
                time.sleep(0.05)
        else:
            raise RuntimeError("nginx did not start")
        assert request(headers={"botfilter_trusted_device": "1", "X-SSL-Client-Verify": "SUCCESS"}) == 403
        assert request("other") == 403, "a different valid certificate bypassed the filter"
        assert request("trusted") == 200, "the pinned verified device was challenged"
    finally:
        process.terminate()
        process.wait(timeout=10)
        log.close()
