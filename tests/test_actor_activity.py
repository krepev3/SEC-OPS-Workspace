from portal_test_support import sign_in_client
"""Public observations: units, time windows, partial coverage and API boundary."""
import http.client
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from actor_activity import ActorActivity, aggregate_activity
from intel_status import IntelStatus
from portable_secops import PortableSecOpsHandler
from threat_intel import normalize_feed

NOW = datetime.now(timezone.utc)
ACTORS = {'actors': {'G0007': {'id': 'G0007', 'name': 'APT28', 'aliases': ['Fancy Bear', 'APT28']}}}


def report(name='APT28', **changes):
    return {'url': 'https://news.test/report', 'published': (NOW-timedelta(hours=1)).isoformat(),
            'actorIds': ['G0007'] if name == 'APT28' else [], 'ransomwareNames': [] if name == 'APT28' else [name],
            'otherNames': [], 'title': 'Public research', 'source': 'Publisher', **changes}


def claim(group='Example', **changes):
    return {'id': 'claim-1', 'group': group, 'title': 'Claim title', 'url': 'https://www.ransomlook.io/group/Example',
            'discovered': (NOW-timedelta(hours=1)).isoformat(), **changes}


class ActorActivityTests(unittest.TestCase):
    def aggregate(self, reports=(), claims=(), **options):
        return aggregate_activity(ACTORS, {'stories': list(reports)}, {'claims': list(claims)}, now=NOW, **options)

    def test_deduplicates_observations_and_excludes_future_old_invalid_dates(self):
        valid = claim()
        result = self.aggregate([report(), report()], [valid, valid,
            claim(id='future', discovered=(NOW+timedelta(seconds=1)).isoformat()),
            claim(id='old', discovered=(NOW-timedelta(days=31)).isoformat()),
            claim(id='bad', discovered='not a date')])
        self.assertEqual(result['total'], 1)
        self.assertEqual(result['counts']['claimPosts'], 1)
        self.assertEqual(result['counts']['publicReports'], 1)
        self.assertIsNone(result['counts']['attackAttempts'])
        self.assertEqual(result['segments'][0]['percent'], 100)
        self.assertEqual(result['rows'][0]['exampleCount'], 1)

    def test_window_boundaries_and_catalogue_labels_do_not_create_activity(self):
        result = self.aggregate(claims=[claim(discovered=(NOW-timedelta(days=7)).isoformat())], days=7)
        self.assertEqual(result['total'], 1)
        self.assertEqual(self.aggregate(claims=[claim(discovered=(NOW-timedelta(days=7, seconds=1)).isoformat())], days=7)['total'], 0)
        empty = aggregate_activity(ACTORS, {}, {'providers': {'look-groups': ['Example']}, 'deepdarkListings': [{'name': 'Example', 'statuses': ['ONLINE']}]}, now=NOW)
        self.assertEqual(empty['rows'], [])
        self.assertEqual(empty['observedActors'], 0)

    def test_report_names_overlap_but_known_profile_aliases_count_once(self):
        result = self.aggregate([report(otherNames=['APT28', 'Fancy Bear', 'APT99'], ransomwareNames=['Fancy Bear', 'Example', 'example'])], measure='reports')
        self.assertEqual(result['counts']['publicReports'], 1)
        self.assertEqual(result['total'], 3)
        self.assertEqual({row['name'] for row in result['rows']}, {'APT28', 'APT99', 'Example'})
        self.assertTrue(all(row['reports'] == 1 for row in result['rows']))
        self.assertAlmostEqual(sum(row['percent'] for row in result['segments']), 100)

    def test_attempt_wording_counts_reports_not_attempts_and_preserves_unknown(self):
        reports = [report(attemptLanguage=True), report(url='https://news.test/negative', attemptLanguage=False),
                   report(url='https://news.test/old'), report(name='Unmapped', url='https://news.test/unmapped', ransomwareNames=[], attemptLanguage=True)]
        result = self.aggregate(reports, measure='attempt_reports')
        self.assertEqual(result['total'], 1)
        self.assertEqual(result['counts']['attemptRelatedReports'], 2)
        self.assertEqual(result['counts']['attemptRelatedReportsWithoutNames'], 1)
        self.assertEqual(result['counts']['reportsCheckedForAttemptLanguage'], 3)
        self.assertEqual(result['counts']['reportsWithoutAttemptClassification'], 1)
        self.assertIsNone(result['counts']['attackAttempts'])
        actor = result['rows'][0]
        self.assertEqual(actor['reports'], 3)
        self.assertEqual(actor['attempt_classified_reports'], 2)
        self.assertEqual([row['url'] for row in actor['examples']], ['https://news.test/report'])

    def test_attempt_wording_is_a_topic_flag_even_with_negation(self):
        for wording, expected in [('APT28 attempted to exploit a service.', True), ('No attack attempts were observed from APT28.', True),
                                  ('APT28 exploited a service.', False), ('APT28 attack attempts were blocked.', True)]:
            xml = f'<rss><channel><item><title>{wording}</title><link>https://news.test/item</link><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>'.encode()
            item = normalize_feed(xml, 'cisa', ACTORS['actors'], NOW)[0]
            self.assertIs(item['attemptLanguage'], expected)

    def test_other_bucket_conserves_mass_and_all_rows_keep_individual_counts(self):
        claims = [claim(group=f'Group {i}', id=f'{i}-{j}') for i in range(12) for j in range(i+1)]
        result = self.aggregate(claims=claims)
        self.assertEqual(len(result['segments']), 8)
        other = result['segments'][-1]
        self.assertEqual(other['id'], 'other-actors')
        self.assertEqual(len(other['actorIds']), 5)
        self.assertEqual(sum(row['value'] for row in result['segments']), len(claims))
        self.assertAlmostEqual(sum(row['percent'] for row in result['segments']), 100)
        self.assertEqual(len(result['rows']), 12)

    def test_catalogue_news_names_need_actor_context_and_ordinary_words_are_not_actors(self):
        cases = [
            ('APT28 uses a global ransomware payload. Follow on Bluesky and Telegram.', []),
            ('Interlock ransomware delivered a payload. Unknown operators also used Telegram.', ['Interlock']),
            ('The ransomware gang known as Global claimed an organisation.', ['Global']),
            ('A Qilin ransomware operation was reported.', ['Qilin']),
            ('APT28 used Quantum computing and Shadow processes.', []),
        ]
        for title, names in cases:
            xml = f'<rss><channel><item><title>{title}</title><link>https://news.test/item</link><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>'.encode()
            row = normalize_feed(xml, 'cisa', ACTORS['actors'], NOW, ['Interlock','Qilin','Global','payload','Bluesky','Telegram','Quantum','Shadow'])[0]
            self.assertEqual(row['ransomwareNames'], names)

    def test_popup_examples_match_measure_and_cap_does_not_hide_selected_evidence(self):
        reports = [report(name='Example', url=f'https://news.test/{i}') for i in range(20)]
        result = self.aggregate(reports, [claim()], measure='claims')
        self.assertEqual(result['rows'][0]['exampleCount'], 1)
        self.assertEqual(result['rows'][0]['examples'][0]['kind'], 'Public operator claim')
        result = self.aggregate(reports, [claim()], measure='reports')
        self.assertEqual(result['rows'][0]['exampleCount'], 20)
        self.assertEqual(len(result['rows'][0]['examples']), 12)
        self.assertTrue(all(item['kind'] != 'Public operator claim' for item in result['rows'][0]['examples']))

    def test_missing_dates_and_unnamed_reports_never_make_actor_slices(self):
        result = self.aggregate([report(published=None), report(actorIds=[], attemptLanguage=True)], measure='reports')
        self.assertEqual(result['counts']['publicReports'], 1)
        self.assertEqual(result['counts']['reportsWithoutActorNames'], 1)
        self.assertEqual(result['segments'], [])


class ActivitySnapshotTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name); self.owner = IntelStatus(self.root)
        self.owner.schedule = lambda key, loader, ttl, force: {**self.owner.cached(key), 'updating': False, 'stale': False}
        self.activity = ActorActivity(self.owner)

    def test_missing_versus_measured_zero_and_partial_source_failure(self):
        self.assertFalse(self.activity.snapshot()['available'])
        stamp = NOW.isoformat()
        self.owner.records['threat-ransomware-v1'] = {'fetchedAt': stamp, 'data': {'sources': {'look-posts': {'fetchedAt': stamp}, 'look-recent': {'fetchedAt': stamp}}, 'claims': []}}
        result = self.activity.snapshot()
        self.assertTrue(result['available']); self.assertEqual(result['total'], 0)
        self.assertEqual(result['sources']['claims']['state'], 'ready')
        self.owner.records['threat-ransomware-v1']['data']['sources']['look-recent']['error'] = 'offline'
        self.assertEqual(self.activity.snapshot()['sources']['claims']['state'], 'cached')
        self.owner.records['threat-ransomware-v1']['data']['sources']['look-posts']['fetchedAt'] = (NOW-timedelta(days=1)).isoformat()
        self.assertEqual(self.activity.snapshot()['sources']['claims']['state'], 'cached')

    def test_attempt_classification_unknown_is_unavailable_then_partial_known_is_available(self):
        self.owner.records['threat-news-v1'] = {'fetchedAt': NOW.isoformat(), 'data': {'stories': [report()], 'attemptSchema': 1}}
        self.assertFalse(self.activity.snapshot(measure='attempt_reports')['available'])
        self.owner.records['threat-news-v1']['data']['stories'].append(report(url='https://news.test/new', attemptLanguage=False))
        result = self.activity.snapshot(measure='attempt_reports')
        self.assertTrue(result['available']); self.assertEqual(result['total'], 0)
        self.assertEqual(result['counts']['reportsWithoutAttemptClassification'], 1)
        self.owner.records['threat-news-v1']['data']['stories'] = []
        self.assertTrue(self.activity.snapshot(measure='attempt_reports')['available'])

    def test_bad_parameters_rejected_before_scheduling_any_sources(self):
        with patch.object(self.owner.threat, 'tick') as tick:
            for days, measure in [('2','claims'), ('030','claims'), (True,'claims'), ('30','private'), ('../','claims')]:
                with self.assertRaises(ValueError): self.activity.snapshot(days,measure)
            tick.assert_not_called()

    def test_pending_legacy_matcher_refresh_cannot_supply_unvalidated_actor_names(self):
        legacy = report(name='payload', attemptLanguage=True)
        self.owner.records['threat-news-v1'] = {'fetchedAt': NOW.isoformat(), 'error': 'offline',
            'data': {'stories': [legacy], 'ransomwareMatcherVersion': 2, 'attemptSchema': 1}}
        result = self.activity.snapshot(measure='reports')
        self.assertEqual(result['counts']['publicReports'], 1)
        self.assertEqual(result['rows'], [])
        self.assertTrue(result['updating'])
        self.assertEqual(result['sources']['reports']['state'], 'cached')
        # Read-time filtering leaves the source cache available for the normal migration loader.
        self.assertEqual(self.owner.cached('threat-news-v1')['data']['stories'][0]['ransomwareNames'], ['payload'])

    def test_api_validation_and_cross_site_boundary(self):
        class Quiet(PortableSecOpsHandler):
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), partial(Quiet, directory=str(self.root)))
        server.actor_activity = self.activity
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3); self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        for path, headers, status in [('/api/threat-actor-activity',{},200), ('/api/threat-actor-activity?days=7&measure=reports',{},200),
                                      ('/api/threat-actor-activity?days=2',{},400), ('/api/threat-actor-activity?measure=internal',{},400),
                                      ('/api/threat-actor-activity',{'Sec-Fetch-Site':'cross-site'},403)]:
            connection.request('GET', path, headers=headers); response=connection.getresponse()
            self.assertEqual(response.status, status)
            if status == 200:
                self.assertEqual(response.getheader('Cache-Control'),'no-store')
                self.assertIsNone(json.loads(response.read())['counts']['attackAttempts'])
            else: response.read()


if __name__ == '__main__': unittest.main()
