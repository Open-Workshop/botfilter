"""Summarise CAPTCHA and background browser checks without storing state on NGINX nodes.

Each cohort starts at the corresponding offered event. Outcomes are joined by random flow ID,
including events from another server. Counts are best effort: the producer's
bounded telemetry queue and the downstream collector can lose events.
"""
import argparse
from collections import defaultdict
from datetime import datetime
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

EVENT_PREFIX = 'botfilter.challenge_'
BACKGROUND = 'botfilter.background_'


def display_outcome(seen, expired):
    # A flow may be retried, restored from cache or observed out of order.
    # An eventual display wins over all preliminary diagnostics.
    for event, result in (
        ('viewed', 'viewed'), ('passed', 'answer_without_view'), ('failed', 'answer_without_view'),
        ('report_denied', 'report_denied'), ('report_error', 'report_error'),
        ('image_error', 'image_error'), ('load_error', 'load_error'),
        ('pagehide', 'pagehide'), ('hidden', 'hidden'), ('denied', 'denied'),
    ):
        if EVENT_PREFIX + event in seen:
            return result
    issued = EVENT_PREFIX + 'issued' in seen
    if not issued and EVENT_PREFIX + 'unavailable' in seen:
        return 'unavailable'
    if not expired:
        return 'pending'
    return 'unknown_after_issue' if issued else 'unknown_before_issue'


def summarize(events, start_ms, end_ms, as_of_ms, grace_ms):
    if not (0 <= start_ms < end_ms <= as_of_ms) or grace_ms < 0:
        raise ValueError('invalid cohort, report time or ingestion grace')
    flows = {}
    background = {}
    for event in events:
        kind, flow_id = event.get('event'), event.get('flow_id')
        timestamp, ttl = event.get('timestamp_unix_ms'), event.get('challenge_ttl_seconds')
        if not (isinstance(kind, str) and kind.startswith((EVENT_PREFIX, BACKGROUND)) and isinstance(flow_id, str)
                and flow_id and isinstance(timestamp, int) and isinstance(ttl, int) and 1 <= ttl <= 3600
                and start_ms <= timestamp <= as_of_ms):
            continue
        if kind.startswith(BACKGROUND):
            check = background.setdefault(flow_id, {'offered': None, 'seen': set()})
            if kind == BACKGROUND + 'offered' and timestamp < end_ms:
                if check['offered'] is None or timestamp < check['offered']['timestamp_unix_ms']:
                    check['offered'] = event
            check['seen'].add(kind.removeprefix(BACKGROUND))
            continue
        flow = flows.setdefault(flow_id, {'offered': None, 'last_issue': None, 'seen': set()})
        flow['seen'].add(kind)
        if kind == EVENT_PREFIX + 'offered' and start_ms <= timestamp < end_ms:
            if flow['offered'] is None or timestamp < flow['offered']['timestamp_unix_ms']:
                flow['offered'] = event
        if kind == EVENT_PREFIX + 'issued':
            if flow['last_issue'] is None or timestamp > flow['last_issue']['timestamp_unix_ms']:
                flow['last_issue'] = event

    def empty():
        return {'offered': 0, 'page_response': 0, 'viewed': 0, 'issued': 0,
                'passed': 0, 'denied_flows': 0, 'failed_flows': 0, 'unavailable_flows': 0,
                'expired_without_success': 0, 'awaiting_outcome': 0,
                'inconsistent_flows': 0}

    total, groups = empty(), defaultdict(empty)
    display = defaultdict(int)
    for flow in flows.values():
        offer = flow['offered']
        if offer is None:
            continue
        group = groups[(offer.get('reason', 'unknown'), offer.get('origin_host', 'unknown'), offer.get('origin_method', 'unknown'))]
        seen = flow['seen']
        passed = EVENT_PREFIX + 'passed' in seen
        issued = EVENT_PREFIX + 'issued' in seen
        viewed = EVENT_PREFIX + 'viewed' in seen
        page = EVENT_PREFIX + 'page_response' in seen
        deadline_event = flow['last_issue'] or offer
        deadline_ms = deadline_event['timestamp_unix_ms'] + deadline_event['challenge_ttl_seconds'] * 1000
        denied = EVENT_PREFIX + 'denied' in seen
        expired = not passed and not denied and as_of_ms >= deadline_ms + grace_ms
        if page:
            display[display_outcome(seen, expired)] += 1
        for item in (total, group):
            item['offered'] += 1
            item['page_response'] += int(page)
            item['viewed'] += int(viewed)
            item['issued'] += int(issued)
            item['passed'] += int(passed)
            item['denied_flows'] += int(denied)
            item['failed_flows'] += int(EVENT_PREFIX + 'failed' in seen)
            item['unavailable_flows'] += int(EVENT_PREFIX + 'unavailable' in seen)
            item['expired_without_success'] += int(expired)
            item['awaiting_outcome'] += int(not passed and not denied and not expired)
            item['inconsistent_flows'] += int((passed and not issued) or (viewed and not page))
    # A missing callback may just be a closed tab. Count actual enforcement
    # separately, even if several requests hit the same expired marker.
    checks = dict.fromkeys(('offered', 'passed', 'denied', 'escalated',
                            'timed_out', 'expired_without_callback', 'awaiting_outcome'), 0)
    for check in background.values():
        offer = check['offered']
        if offer is None:
            continue
        checks['offered'] += 1
        for outcome in ('denied', 'timeout', 'escalated', 'passed'):
            if outcome in check['seen']:
                checks['timed_out' if outcome == 'timeout' else outcome] += 1
                break
        else:
            deadline = offer['timestamp_unix_ms'] + offer['challenge_ttl_seconds'] * 1000
            checks['expired_without_callback' if as_of_ms >= deadline + grace_ms else 'awaiting_outcome'] += 1
    return {'totals': total, 'background_checks': checks, 'display': dict(display),
            'groups': [{'reason': reason, 'origin_host': host, 'origin_method': method, **values}
                       for (reason, host, method), values in sorted(groups.items())],
            'flows_without_offer_in_cohort': sum(flow['offered'] is None for flow in flows.values())}


def parse_time(value):
    if value == 'now':
        return int(datetime.now().astimezone().timestamp() * 1000)
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('timestamps must include a timezone')
    return int(parsed.timestamp() * 1000)


def fetch_events(url, index, authorization, start_ms, as_of_ms, page_size, max_events, scroll):
    if not 1 <= page_size <= 10000 or max_events < page_size:
        raise ValueError('invalid page size or max events')
    if not index or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_*.,' for c in index):
        raise ValueError('invalid index pattern')

    def request(path, data, method='POST'):
        req = urllib.request.Request(url.rstrip('/') + path, data=json.dumps(data).encode(), method=method,
                                     headers={'Authorization': authorization, 'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)

    query = {'size': page_size, '_source': ['message'], 'query': {'bool': {'filter': [
        {'range': {'@timestamp': {'gte': start_ms, 'lte': as_of_ms, 'format': 'epoch_millis'}}},
        {'bool': {'should': [{'exists': {'field': 'labels.botfilter_flow_id'}},
                             {'exists': {'field': 'botfilter_flow_id'}}], 'minimum_should_match': 1}},
    ]}}}
    response = request('/' + index + '/_search?scroll=' + urllib.parse.quote(scroll), query)
    scroll_id = response.get('_scroll_id')
    count = 0
    try:
        while response['hits']['hits']:
            for hit in response['hits']['hits']:
                count += 1
                if count > max_events:
                    raise RuntimeError('event limit reached; narrow the interval or increase the configured limit')
                try:
                    event = json.loads(hit['_source']['message'])
                except (KeyError, ValueError, TypeError):
                    continue
                yield event
            response = request('/_search/scroll', {'scroll': scroll, 'scroll_id': scroll_id})
            scroll_id = response.get('_scroll_id', scroll_id)
    finally:
        if scroll_id:
            try: request('/_search/scroll', {'scroll_id': [scroll_id]}, 'DELETE')
            except (OSError, urllib.error.URLError): pass


def main():
    parser = argparse.ArgumentParser(description='Report CAPTCHA and background browser checks separately')
    for name in ('url', 'index', 'authorization-env', 'cohort-start', 'cohort-end', 'as-of', 'scroll'):
        parser.add_argument('--' + name, required=True)
    for name in ('grace-seconds', 'page-size', 'max-events'):
        parser.add_argument('--' + name, required=True, type=int)
    args = parser.parse_args()
    authorization = os.environ.get(args.authorization_env)
    if not authorization:
        parser.error('the named authorization environment variable is empty')
    start, end, now = map(parse_time, (args.cohort_start, args.cohort_end, args.as_of))
    report = summarize(fetch_events(args.url, args.index, authorization, start, now, args.page_size, args.max_events, args.scroll), start, end, now, args.grace_seconds * 1000)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    try: main()
    except (ValueError, RuntimeError, OSError, urllib.error.URLError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
