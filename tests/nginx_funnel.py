"""Exercise correlated CAPTCHA events against isolated NGINX and real challenges."""
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
nginx = pathlib.Path(os.environ['BOTFILTER_NGINX']).resolve()
module = pathlib.Path(os.environ['BOTFILTER_MODULE']).resolve()
helper = pathlib.Path(os.environ['BOTFILTER_TEST_HELPER']).resolve()
ua = 'FunnelTest/1.0'

def request(base, path, *, data=None, headers=None):
    req = urllib.request.Request(base + path, data=data, headers={'User-Agent': ua, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()

def events(path):
    result = []
    for line in path.read_text(errors='replace').splitlines():
        try: value = json.loads(line)
        except ValueError: continue
        if value.get('event', '').startswith(('botfilter.challenge_', 'botfilter.browser_check_', 'botfilter.captcha_')): result.append(value)
    return result

with tempfile.TemporaryDirectory(prefix='botfilter-funnel-') as name:
    temp = pathlib.Path(name)
    (temp / 'logs').mkdir()
    (temp / 'secret').write_bytes(os.urandom(32))
    (temp / 'policy.lua').write_text("""
return function(r)
    if r.stage == "request" then return {action="challenge", reason="risk_test"} end
    if r.stage == "browser_check" and r.direct and r.webdriver == false and r.languages == 2
        and r.screen_width == 1600 and r.screen_height == 1600 then
        return {action="challenge", reason="screen_test"}
    end
    return {action="deny", reason="missing_browser_context"}
end
""")
    source = (root / 'examples/botfilter.toml').read_text()
    source = source.split('\n[[crawlers.rules]]')[0] + '\nrules = []\n'
    source = source.replace('monitored_hosts = ["example.test"]', 'monitored_hosts = ["127.0.0.1"]')
    source = source.replace('captcha_pool_size = 32', 'captcha_pool_size = 2').replace('captcha_workers = 2', 'captcha_workers = 1')
    for old, new in {
        'policy.lua': temp / 'policy.lua', '../templates/challenge.html': root / 'templates/challenge.html', '../templates/browser-check.html': root / 'templates/browser-check.html', '../web/browser-check.js': root / 'web/browser-check.js', '../web/obfuscate.mjs': root / 'web/obfuscate.mjs',
        '../templates/denied.html': root / 'templates/denied.html', '../assets/challenge.js': root / 'assets/challenge.js',
        'GeoLite2-Country.mmdb': root / 'tests/fixtures/GeoIP2-City-Test.mmdb', 'GeoLite2-ASN.mmdb': root / 'tests/fixtures/GeoLite2-ASN-Test.mmdb', 'secret.key': temp / 'secret',
    }.items(): source = source.replace('"' + old + '"', json.dumps(str(new)))
    (temp / 'botfilter.toml').write_text(source)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    (temp / 'nginx.conf').write_text(f'''
load_module "{module}";
daemon off; master_process on; worker_processes 2;
error_log "{temp}/error.log" notice; pid "{temp}/nginx.pid";
thread_pool botfilter threads=2 max_queue=32;
events {{ worker_connections 128; }}
http {{ access_log off; client_body_buffer_size 16k; botfilter_config "{temp}/botfilter.toml";
  server {{ listen 127.0.0.1:{port}; root "{temp}"; }} }}
''')
    subprocess.run([str(nginx), '-t', '-p', str(temp), '-c', str(temp / 'nginx.conf')], check=True, capture_output=True)
    process = subprocess.Popen([str(nginx), '-p', str(temp), '-c', str(temp / 'nginx.conf')], stderr=subprocess.DEVNULL)
    base = f'http://127.0.0.1:{port}'
    try:
        for _ in range(600):
            try: status, _, page = request(base, '/mod/1'); break
            except OSError:
                if process.poll() is not None: raise RuntimeError('NGINX exited')
                time.sleep(.05)
        signals = {'webdriver': False, 'languages': 2, 'screen_width': 1600, 'screen_height': 1600}
        def precheck(path, first):
            assert b'data-flow=' not in first
            ticket = re.search(rb'data-ticket="([A-Za-z0-9_-]+)"', first).group(1).decode()
            code, headers, _ = request(base, '/__botfilter/browser-check',
                    data=json.dumps(dict(ticket=ticket, signals=signals)).encode(),
                    headers={'Content-Type': 'application/json'})
            assert code == 200 and headers['Set-Cookie'].startswith('botfilter_check=')
            cookie = headers['Set-Cookie'].split(';', 1)[0]
            status, _, page = request(base, path, headers={'Cookie': cookie})
            assert status == 403 and b'data-flow=' in page
            return page, cookie

        assert status == 403
        page, cookie = precheck('/mod/1', page)
        match = re.search(rb'data-flow="([A-Za-z0-9_-]+)"', page)
        assert match and b'risk_test' not in page
        flow = match.group(1).decode()
        def display(event, token, **extra):
            data = json.dumps(dict(event=event, token=token, **extra)).encode()
            code, headers, _ = request(base, '/__botfilter/display', data=data,
                                       headers={'Content-Type':'application/json'})
            assert 'Set-Cookie' not in headers
            return code
        assert request(base, '/__botfilter/display')[0] == 404
        assert display('viewed', flow) == 403
        assert display('passed', flow) == 400
        assert display('pagehide', flow, flow_id='forged') == 400
        for event in ('load_error', 'pagehide', 'report_error', 'report_denied'):
            assert display(event, flow) == 204
        def issue(token):
            headers = {'Cookie': cookie, 'X-Botfilter-Flow': token, 'X-Botfilter-Signals': json.dumps(signals)}
            for _ in range(100):
                status, _, raw = request(base, '/__botfilter/challenge', headers=headers)
                if status == 200: break
                assert status == 503
                time.sleep(.05)
            assert status == 200
            assert request(base, '/__botfilter/challenge', headers=headers)[0] == 403
            challenge = json.loads(raw)
            assert display('pagehide', challenge['ticket']) == 403
            for event in ('hidden', 'image_error', 'viewed'):
                assert display(event, challenge['ticket']) == 204
            points = json.loads(subprocess.check_output([str(helper), str(temp / 'secret')], input=challenge['ticket'].encode()))
            assert len(points) == challenge['click_count'] == 4
            solution = json.loads(subprocess.check_output(['node', str(root / 'web/test-solve.mjs')], input=json.dumps(challenge['altcha']).encode()))
            return dict(ticket=challenge['ticket'], points=points, solution=solution, browser_signals=signals)

        def verify(body):
            return request(base, '/__botfilter/verify', data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})

        def reject(body):
            status, headers, raw = verify(dict(body, points=list(reversed(body['points']))))
            assert status == 403 and 'Set-Cookie' not in headers
            # Even a correct answer cannot be submitted after a mistake.
            status, headers, replay = verify(body)
            assert status == 403 and 'Set-Cookie' not in headers and not json.loads(replay).get('retry_flow')
            return json.loads(raw)['retry_flow']

        first = issue(flow)
        second = issue(reject(first))
        assert first['ticket'] != second['ticket']
        status, headers, _ = verify(second)
        assert status == 200 and 'Set-Cookie' in headers
        assert verify(second)[0] == 403
        status, _, abandoned_page = request(base, '/mod/2')
        assert status == 403
        abandoned_page, _ = precheck('/mod/2', abandoned_page)
        first_names = re.search(rb'data-bindings="([A-Za-z0-9_ -]+)"', page).group(1).split()
        next_names = re.search(rb'data-bindings="([A-Za-z0-9_ -]+)"', abandoned_page).group(1).split()
        assert len(first_names) == len(set(first_names)) == 7
        assert len(next_names) == len(set(next_names)) == 7
        assert set(first_names).isdisjoint(next_names)
        assert b'id="captcha-image"' not in page and b'{{BOTFILTER_' not in page
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            observed = events(temp / 'error.log')
            if sum(e['event'] == 'botfilter.challenge_failed' for e in observed) >= 2 and sum(e['event'] == 'botfilter.challenge_offered' for e in observed) >= 2 and any(e['event'] == 'botfilter.challenge_passed' for e in observed): break
            time.sleep(.05)
        kinds = ('browser_check_offered', 'browser_check_escalated', 'challenge_offered', 'challenge_page_response', 'challenge_viewed', 'challenge_issued', 'challenge_failed', 'challenge_passed')
        kinds += tuple('challenge_' + event for event in (
            'hidden', 'image_error', 'load_error', 'pagehide', 'report_error', 'report_denied'))
        passed = next(e for e in observed if e['event'] == 'botfilter.challenge_passed')
        linked = [e for e in observed if e.get('flow_id') == passed['flow_id']]
        for kind in kinds: assert any(e['event'] == 'botfilter.' + kind for e in linked), (kind, linked)
        assert all(e['reason'] == 'risk_test' and e['origin_method'] == 'GET' for e in linked)
        assert len({e['flow_id'] for e in observed if e['event'] == 'botfilter.challenge_offered'}) == 2
        assert all(t['ticket'] not in json.dumps(observed) for t in (first, second)) and flow not in json.dumps(observed)
        timings = [e for e in observed if e['event'].startswith('botfilter.captcha_')]
        generated = [e for e in timings if e['event'] == 'botfilter.captcha_generation']
        queued = [e for e in timings if e['event'] == 'botfilter.captcha_queue']
        checked = [e for e in timings if e['event'] == 'botfilter.captcha_verification']
        assert len(generated) >= 2 and all(e['outcome_detail'] == 'ready' for e in generated)
        # Reused tickets above are rejected before reaching the verification pool.
        assert [e['outcome_detail'] for e in queued] == ['started', 'started']
        assert sorted(e['outcome_detail'] for e in checked) == ['accepted', 'rejected']
        for e in timings:
            assert set(e) == {'event', 'node_mode', 'duration_ns', 'timestamp_unix_ms', 'outcome_detail'}
            assert e['node_mode'] == 'standalone' and e['timestamp_unix_ms'] > 0
            assert isinstance(e['duration_ns'], int) and e['duration_ns'] > 0
        print('CAPTCHA timings: background generation, queue, accepted and rejected answers, no replay duplicates')
        limit_page, cookie = precheck('/mod/3', request(base, '/mod/3')[2])
        limit_flow = re.search(rb'data-flow="([A-Za-z0-9_-]+)"', limit_page).group(1).decode()
        for _ in range(3):
            assert limit_flow
            limit_flow = reject(issue(limit_flow))
        assert limit_flow is None
        invalid_page, cookie = precheck('/mod/4', request(base, '/mod/4')[2])
        invalid = issue(re.search(rb'data-flow="([A-Za-z0-9_-]+)"', invalid_page).group(1).decode())
        invalid['solution'] = first['solution']
        assert reject(invalid) is None
        print('CAPTCHA offered/viewed/issued/failed/passed events correlate; incomplete flow stays distinct')
    finally:
        process.terminate()
        try: process.wait(timeout=8)
        except subprocess.TimeoutExpired: process.kill(); process.wait()
