import importlib.util
import pathlib
import unittest
from unittest.mock import patch
import json

path = pathlib.Path(__file__).resolve().parents[1] / 'observability/funnel_report.py'
spec = importlib.util.spec_from_file_location('funnel_report', path)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


def event(flow, kind, timestamp, ttl=10, reason='risk', host='site.test'):
    return {'event': 'botfilter.challenge_' + kind, 'flow_id': flow, 'timestamp_unix_ms': timestamp,
            'challenge_ttl_seconds': ttl, 'reason': reason, 'origin_host': host, 'origin_method': 'GET'}


class FunnelReportTest(unittest.TestCase):
    def test_denial_ends_flow_without_counting_a_view_or_timeout(self):
        rows = [event('bot', 'offered', 1100), event('bot', 'denied', 1200)]
        for now in [2000, 25000]:
            totals = report.summarize(rows, 1000, 2000, now, 0)['totals']
            self.assertEqual(totals['denied_flows'], 1)
            for key in ['viewed', 'issued', 'awaiting_outcome', 'expired_without_success']:
                self.assertEqual(totals[key], 0)

    def test_display_retries_hidden_pages_and_silent_clients(self):
        cases = {
            'viewed': ['issued', 'hidden', 'pagehide', 'issued', 'viewed', 'viewed'],
            'answer_without_view': ['issued', 'passed'],
            'image_error': ['issued', 'image_error', 'pagehide'],
            'hidden': ['issued', 'hidden'], 'pagehide': ['pagehide'],
            'load_error': ['load_error'], 'report_error': ['issued', 'report_error'],
            'report_denied': ['issued', 'report_denied'],
            'unknown_after_issue': ['issued'], 'unknown_before_issue': [],
        }
        rows = [event(key, kind, 1000+i) for key, kinds in cases.items()
                for i, kind in enumerate(['offered', 'page_response', *kinds])]
        rows.append(event('no_page', 'offered', 1100))
        data = report.summarize(reversed(rows), 1000, 2000, 20000, 0)
        self.assertEqual(data['display'], dict.fromkeys(cases, 1))
        self.assertEqual(sum(data['display'].values()), data['totals']['page_response'])
        pending = report.summarize(rows, 1000, 2000, 2000, 1000)
        self.assertEqual(pending['display']['pending'], 2)

    def test_fetch_paginates_and_clears_scroll(self):
        calls = []
        responses = [
            {'_scroll_id': 'a', 'hits': {'hits': [{'_source': {'message': json.dumps(event('one', 'offered', 1100))}}]}},
            {'_scroll_id': 'b', 'hits': {'hits': [{'_source': {'message': json.dumps(event('one', 'passed', 1200))}}]}},
            {'_scroll_id': 'b', 'hits': {'hits': []}},
            {'succeeded': True},
        ]

        class Response:
            def __init__(self, value): self.value = value
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return json.dumps(self.value).encode()

        def fake_open(request, timeout):
            calls.append((request.method, request.full_url, json.loads(request.data)))
            self.assertEqual(request.get_header('Authorization'), 'ApiKey test')
            return Response(responses.pop(0))

        with patch.object(report.urllib.request, 'urlopen', fake_open):
            result = list(report.fetch_events('http://localhost:9200', 'logs-*', 'ApiKey test',
                                              1000, 2000, 1, 5, '1m'))
        self.assertEqual(len(result), 2)
        self.assertEqual(calls[-1], ('DELETE', 'http://localhost:9200/_search/scroll', {'scroll_id': ['b']}))
        self.assertEqual(responses, [])

    def test_outcomes_are_joined_across_nodes_and_retries_do_not_inflate_flows(self):
        rows = [
            event('passed', 'issued', 1500), event('passed', 'failed', 2000),
            event('passed', 'offered', 1100), event('passed', 'page_response', 1200),
            event('passed', 'viewed', 1300), event('passed', 'failed', 2000),
            event('passed', 'passed', 3000),
            event('expired', 'offered', 1200, reason='country_cn'),
            event('expired', 'unavailable', 1300, reason='country_cn'),
            event('waiting', 'offered', 1300, ttl=60),
            event('extended', 'offered', 1400), event('extended', 'issued', 9000),
            event('orphan', 'passed', 5000),
        ]
        result = report.summarize(rows, 1000, 2000, 15000, 0)
        self.assertEqual(result['flows_without_offer_in_cohort'], 1)
        self.assertEqual(result['totals'], {
            'offered': 4, 'page_response': 1, 'viewed': 1, 'issued': 2,
            'passed': 1, 'denied_flows': 0, 'failed_flows': 1, 'unavailable_flows': 1,
            'expired_without_success': 1, 'awaiting_outcome': 2, 'inconsistent_flows': 0,
        })
        china = next(group for group in result['groups'] if group['reason'] == 'country_cn')
        self.assertEqual(china['expired_without_success'], 1)
        self.assertEqual(china['unavailable_flows'], 1)

    def test_background_outcomes_and_abandonment_are_separate_from_captcha(self):
        def bg(key, kind, when):
            return {**event(key, kind, when, ttl=300), 'event': 'botfilter.background_' + kind}
        rows = [bg(str(i), 'offered', 1000) for i in range(5)] + [
            bg('0', 'passed', 1200), bg('1', 'denied', 1200), bg('2', 'escalated', 1200),
            bg('3', 'timeout', 301000), bg('3', 'timeout', 302000), bg('3', 'offered', 1100),
            bg('5', 'offered', 300000), bg('6', 'offered', 301000),
            event('different', 'offered', 1100, reason='background_timeout'),
        ]
        data = report.summarize(reversed(rows), 1000, 301000, 310000, 1000)
        self.assertEqual(data['background_checks'], {
            'offered': 6, 'passed': 1, 'denied': 1, 'escalated': 1,
            'timed_out': 1, 'expired_without_callback': 1, 'awaiting_outcome': 1,
        })
        self.assertEqual(data['totals']['offered'], 1)
        self.assertEqual(data['flows_without_offer_in_cohort'], 0)

    def test_grace_period_missing_events_and_cohort_boundary(self):
        rows = [event('flow', 'offered', 1000), event('flow', 'viewed', 1001),
                event('flow', 'passed', 2000), event('outside', 'offered', 2000)]
        data = report.summarize(rows, 1000, 2000, 12000, 3000)
        self.assertEqual(data['totals']['offered'], 1)
        self.assertEqual(data['totals']['inconsistent_flows'], 1)
        pending = report.summarize([event('flow', 'offered', 1000)], 1000, 2000, 12000, 3000)
        self.assertEqual(pending['totals']['awaiting_outcome'], 1)
        expired = report.summarize([event('flow', 'offered', 1000)], 1000, 2000, 14000, 3000)
        self.assertEqual(expired['totals']['expired_without_success'], 1)
        with self.assertRaises(ValueError):
            report.summarize(rows, 1000, 2000, 1999, 0)


if __name__ == '__main__':
    unittest.main()
