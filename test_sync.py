#!/usr/bin/env python3

import json
import logging
import re
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, create_autospec, patch

import requests

from sync import (
    TechnitiumAPI, OPNsenseAPI, DNSSync, DnsEntry, LogBuffer, MANAGED_COMMENT,
    OPNsenseError, TechnitiumError, create_dashboard_app, main, sync_state, valid_ipv4,
)

ENV = {
    'OPNSENSE_URL': 'https://opnsense.test',
    'OPNSENSE_API_KEY': 'key',
    'OPNSENSE_API_SECRET': 'secret',
    'TECHNITIUM_URL': 'http://technitium.test:5380',
    'TECHNITIUM_TOKEN': 'tok',
    'DNS_ZONE': 'home.arpa',
    'SYNC_INTERVAL_MINUTES': '5',
    'DASHBOARD_ENABLED': 'false',
    'STATIC_ENTRIES': '',
}


def mark_reached(api, result):
    def side_effect(*_):
        api.endpoint_reached = True
        return result
    return side_effect


def make_response(status, body=None):
    response = requests.Response()
    response.status_code = status
    response.url = 'http://test/api/x'
    response.reason = 'Reason'
    response._content = json.dumps(body or {'status': 'ok'}).encode()
    return response


def managed(ip):
    return [{'ip': ip, 'comments': MANAGED_COMMENT}]


class TestTechnitiumRequests(unittest.TestCase):
    """What goes over the wire, and how the replies are read."""

    def call(self, reply, method, *args):
        api = TechnitiumAPI('http://technitium.test/', 'tok')
        with patch.object(api.session, 'post', return_value=make_response(200, reply)) as mock_post:
            result = getattr(api, method)(*args)
        (url,), data = mock_post.call_args.args, dict(mock_post.call_args.kwargs['data'])
        self.assertEqual(data.pop('token'), 'tok')
        return result, url.removeprefix('http://technitium.test/api'), data

    def test_record_requests(self):
        record = {'zone': 'home.arpa', 'type': 'A', 'ipAddress': '10.0.0.5'}
        for name, domain in (('printer', 'printer.home.arpa'), ('@', 'home.arpa')):
            for method, args, path, data in (
                ('add_record', ('10.0.0.5',), 'add', {**record, 'ttl': 300, 'comments': MANAGED_COMMENT}),
                ('update_record', ('10.0.0.6', '10.0.0.5', 'note'), 'update',
                 {**record, 'newIpAddress': '10.0.0.6', 'ttl': 300, 'comments': 'note'}),
                ('delete_record', ('10.0.0.5',), 'delete', record),
            ):
                with self.subTest(method, name=name):
                    self.assertEqual(self.call({'status': 'ok'}, method, 'home.arpa', name, *args),
                                     (True, f'/zones/records/{path}', {**data, 'domain': domain}))
                    self.assertFalse(self.call({'status': 'error', 'errorMessage': 'Access was denied.'}, method, 'home.arpa', name, *args)[0])

    def test_add_existing_record_is_fine(self):
        reply = {'status': 'error', 'errorMessage': 'Cannot add record: record already exists.'}
        self.assertTrue(self.call(reply, 'add_record', 'home.arpa', 'nas', '10.0.0.1')[0])

    def test_create_zone(self):
        for status, expected in (('ok', True), ('error', False)):
            self.assertEqual(self.call({'status': status}, 'create_zone', 'home.arpa'),
                             (expected, '/zones/create', {'zone': 'home.arpa', 'type': 'Primary'}))

    def test_get_a_records(self):
        records = [
            {'type': 'AAAA', 'name': 'printer.home.arpa', 'rData': {'ipAddress': 'fd00::5'}},
            {'type': 'A', 'name': 'Printer.Home.Arpa', 'rData': {'ipAddress': '10.0.0.5'}, 'comments': MANAGED_COMMENT},
            {'type': 'A', 'name': 'home.arpa', 'rData': {'ipAddress': '10.0.0.1'}},
            {'type': 'CNAME', 'name': 'www.home.arpa', 'rData': {'cname': 'printer.home.arpa'}},
            {'type': 'NS', 'name': 'home.arpa', 'rData': {'nameServer': 'ns1'}},
        ]
        self.assertEqual(self.call({'status': 'ok', 'response': {'records': records}}, 'get_a_records', 'home.arpa'), (
            {
                'printer': managed('10.0.0.5'),
                '@': [{'ip': '10.0.0.1', 'comments': ''}],
                'www': [{'ip': 'printer.home.arpa', 'comments': ''}],
            },
            '/zones/records/get', {'zone': 'home.arpa', 'domain': 'home.arpa', 'listZone': 'true'}))

    def test_read_errors_raise(self):
        for method, args in (('get_records', ('home.arpa',)), ('list_zones', ())):
            with self.assertRaises(TechnitiumError):
                self.call({'status': 'error', 'errorMessage': 'denied'}, method, *args)


class TestTechnitiumFailures(unittest.TestCase):

    def setUp(self):
        self.api = TechnitiumAPI('http://technitium.test', 'secret-token')

    def test_token_not_in_url_and_4xx_not_retried(self):
        with patch.object(self.api.session, 'post', return_value=make_response(400)) as mock_post, \
             self.assertRaises(TechnitiumError) as ctx:
            self.api._api_call('/zones/list')
        mock_post.assert_called_once_with('http://technitium.test/api/zones/list', data={'token': 'secret-token'}, timeout=(5, 30))
        self.assertNotIn('secret-token', str(ctx.exception))

    def test_5xx_retried(self):
        with patch.object(self.api.session, 'post', return_value=make_response(500)) as mock_post, \
             patch('sync.time.sleep') as mock_sleep, self.assertLogs('sync') as logs, self.assertRaises(TechnitiumError) as ctx:
            self.api._api_call('/zones/list')
        self.assertNotIn('secret-token', f'{logs.output} {ctx.exception}')
        self.assertEqual(mock_post.call_count, 3)
        self.assertEqual([c.args[0] for c in mock_sleep.call_args_list], [1, 2])

    def test_stop_event_aborts_backoff(self):
        self.api._stop = threading.Event()
        self.api._stop.set()
        with patch.object(self.api.session, 'post', return_value=make_response(500)) as mock_post, \
             self.assertRaisesRegex(TechnitiumError, 'Abbruch'):
            self.api._api_call('/zones/list')
        mock_post.assert_called_once()

    def test_params_not_mutated(self):
        params = {'zone': 'home.arpa'}
        with patch.object(self.api.session, 'post', return_value=make_response(200)):
            self.api._api_call('/zones/list', params)
        self.assertEqual(params, {'zone': 'home.arpa'})


class TestOPNsenseRows(unittest.TestCase):
    """Rows and paths as the OPNsense controllers send them."""

    OLD, LATER = int(time.time()) - 600, int(time.time()) + 600

    def fetch(self, method, replies):
        """replies: path -> list of rows, whole body, or HTTP status; a missing path is a 404"""
        api = OPNsenseAPI('https://opnsense.test', 'key', 'secret', verify_ssl=True)

        def request(verb, url, json, verify, timeout):
            self.assertEqual((verb, json), ('GET', None) if url.endswith('/get') else
                             ('POST', {'current': 1, 'rowCount': -1, 'searchPhrase': '', 'sort': {}}))
            self.assertEqual((verify, timeout), (True, (5, 30)))
            reply = replies.get(url.removeprefix('https://opnsense.test'), 404)
            if isinstance(reply, int):
                return make_response(reply)
            return make_response(200, {'rows': reply} if isinstance(reply, list) else reply)
        with patch.object(api.session, 'request', side_effect=request), self.assertNoLogs('sync', 'WARNING'):
            return getattr(api, method)(), api

    def test_active_leases_of_each_server(self):
        for source, path, live, gone in (
            ('KEA', '/api/kea/leases4/search', {'state': 0, 'expire': self.LATER}, {'state': 0, 'expire': self.OLD}),
            # up to 26.1.5 every value is text and a disabled Kea still returns its old leases
            ('KEA', '/api/kea/leases4/search', {'state': '0', 'expire': str(self.LATER)}, {'state': '0', 'expire': str(self.OLD)}),
            ('Dnsmasq', '/api/dnsmasq/leases/search', {'expire': 0}, {'hostname': '*'}),
            # a disabled Dnsmasq keeps its lease file, too
            ('Dnsmasq', '/api/dnsmasq/leases/search', {'expire': self.LATER}, {'expire': self.OLD}),
            ('Dnsmasq', '/api/dnsmasq/leases/search', {'expire': self.LATER}, {'address': 'fd00::2'}),
            ('ISC', '/api/dhcpv4/leases/searchLease', {'status': 'offline'}, {'hostname': ''}),
        ):
            with self.subTest(source, live=live, gone=gone):
                entries, api = self.fetch('get_dhcp_leases', {path: [
                    {'address': '10.0.0.1', 'hostname': 'live', **live}, {'address': '10.0.0.2', 'hostname': 'gone', **gone}]})
                self.assertEqual(entries, [DnsEntry('live', '10.0.0.1', '')])
                self.assertEqual((api._last_dhcp_source, api.endpoint_reached), (source, True))

    def test_two_servers_are_added_up(self):
        entries, api = self.fetch('get_dhcp_leases', {
            '/api/kea/leases4/search': [{'address': '10.0.0.1', 'hostname': 'laptop', 'expire': self.LATER}],
            '/api/dnsmasq/leases/search': [{'address': '10.0.50.1', 'hostname': 'camera', 'expire': self.LATER}],
            '/api/dhcpv4/leases/searchLease': [{'address': '10.0.60.1', 'hostname': 'tv'}]})
        self.assertEqual([e.hostname for e in entries], ['tv', 'camera', 'laptop'])
        self.assertEqual(api._last_dhcp_source, 'KEA + Dnsmasq + ISC')

    def test_no_leases(self):
        entries, api = self.fetch('get_dhcp_leases', {'/api/kea/leases4/search': []})
        self.assertEqual((entries, api._last_dhcp_source, api.endpoint_reached), ([], 'none', True))

    def test_newest_lease_wins(self):
        entries, _ = self.fetch('get_dhcp_leases', {'/api/kea/leases4/search': [
            {'address': '10.0.10.5', 'hostname': 'laptop', 'valid_lifetime': 600, 'expire': self.LATER + 500},
            {'address': '10.0.20.5', 'hostname': 'laptop', 'valid_lifetime': 86400, 'expire': self.LATER + 80000},
            {'address': '10.0.10.4', 'hostname': 'laptop', 'valid_lifetime': '600', 'expire': str(self.LATER + 400)}]})
        self.assertEqual([e.ip for e in entries], ['10.0.20.5', '10.0.10.4', '10.0.10.5'])

    def test_reserved_host_keeps_its_name(self):
        for yes, no in (('1', '0'), ('hwaddr', ''), (['hwaddr'], [])):
            entries, _ = self.fetch('get_dhcp_leases', {'/api/dnsmasq/leases/search': [
                {'address': '10.0.0.10', 'hostname': 'nas', 'expire': self.LATER, 'is_reserved': yes},
                {'address': '10.0.0.150', 'hostname': 'nas-', 'expire': self.LATER + 9, 'is_reserved': no}]})
            self.assertEqual([e.ip for e in entries], ['10.0.0.150', '10.0.0.10'])

    def test_isc_order(self):
        entries, _ = self.fetch('get_dhcp_leases', {'/api/dhcpv4/leases/searchLease': [
            {'address': '10.0.0.5', 'hostname': 'nas', 'type': 'static', 'starts': ''},
            {'address': '10.0.0.20', 'hostname': 'nas', 'type': 'dynamic', 'starts': '2026/12/25 09:00:00'},
            {'address': '10.0.0.150', 'hostname': 'nas', 'type': 'dynamic', 'starts': '2026/12/25 08:00:00'}]})
        self.assertEqual([e.ip for e in entries], ['10.0.0.150', '10.0.0.20', '10.0.0.5'])

    def test_static_mappings(self):
        override = {'enabled': '1', 'hostname': 'nas', 'domain': 'Home.Arpa', 'rr': 'A', 'server': '10.0.0.4'}
        replies = {
            '/api/kea/dhcpv4/get': {'dhcpv4': {'general': {'enabled': '1'}}},
            '/api/kea/dhcpv4/search_reservation': [
                {'ip_address': '10.0.0.3', 'hostname': 'printer.lan', 'description': 'x'},
                {'ip_address': '10.0.0.9', 'hostname': '', 'description': 'Office Printer'},
                {'ip_address': '', 'hostname': 'no-fixed-address'}],
            '/api/unbound/settings/search_host_override': [
                override, {**override, 'hostname': 'old', 'rr': 'A (IPv4 address)'},
                {**override, 'hostname': 'off', 'enabled': '0'}, {**override, 'hostname': 'nas.lab'},
                {**override, 'hostname': 'v6', 'rr': 'AAAA', 'server': 'fe80::1'}, {**override, 'rr': 'MX'}],
        }
        overrides = [DnsEntry('nas', '10.0.0.4', 'home.arpa'), DnsEntry('old', '10.0.0.4', 'home.arpa')]
        self.assertEqual(self.fetch('get_static_mappings', replies)[0], [DnsEntry('printer', '10.0.0.3', ''), *overrides])
        # Kea is off, its reservations are only left-over config
        replies['/api/kea/dhcpv4/get'] = {'dhcpv4': {'general': {'enabled': '0'}}}
        self.assertEqual(self.fetch('get_static_mappings', replies)[0], overrides)

    def test_only_404_means_absent(self):
        for reply, kea in ((401, 404), (403, 404), (500, [{'address': '10.0.0.1', 'hostname': 'laptop'}]), ({'status': 'failed'}, 404)):
            for method, path in (('get_dhcp_leases', '/api/dnsmasq/leases/search'),
                                 ('get_static_mappings', '/api/unbound/settings/search_host_override')):
                with self.subTest(reply=reply, method=method), self.assertRaises(OPNsenseError):
                    self.fetch(method, {'/api/kea/leases4/search': kea, path: reply})

    def test_timeout_raises(self):
        api = OPNsenseAPI('https://opnsense.test', 'key', 'secret')
        self.assertEqual(api.session.auth, ('key', 'secret'))
        with patch.object(api.session, 'request', side_effect=requests.exceptions.Timeout('timeout')), \
             self.assertRaises(OPNsenseError):
            api.get_dhcp_leases()

    def test_discover_reports_every_list(self):
        api = OPNsenseAPI('https://opnsense.test', 'key', 'secret')
        with patch.object(api, '_rows', side_effect=[[{'address': '10.0.0.1'}], OPNsenseError('403'), None, None, []]), \
             self.assertLogs('sync', 'INFO') as logs:
            api.discover_endpoints()
        self.assertEqual(len(logs.output), 5)
        for expected, line in zip(("1 rows, keys=['address']", '403', '404', '404', '0 rows'), logs.output):
            self.assertIn(expected, line)


class TestHostnameAndIP(unittest.TestCase):

    def test_sanitize_hostname(self):
        self.assertEqual(OPNsenseAPI._sanitize_hostname('Host.lan.'), 'host')
        self.assertEqual(OPNsenseAPI._sanitize_hostname('my_host'), 'my-host')
        self.assertEqual(OPNsenseAPI._sanitize_hostname('ü-x'), 'x')
        self.assertEqual(OPNsenseAPI._sanitize_hostname('a--b'), 'a-b')
        self.assertEqual(OPNsenseAPI._sanitize_hostname('a' * 62 + '-' + 'b' * 7), 'a' * 62)
        self.assertEqual(OPNsenseAPI._sanitize_hostname('___'), '')

    def test_valid_ipv4(self):
        self.assertTrue(valid_ipv4('192.168.1.1'))
        for ip in ('fe80::1', 'a', '', '999.1.1.1'):
            self.assertFalse(valid_ipv4(ip), ip)


class TestConfig(unittest.TestCase):

    def build(self, **env):
        with patch.dict('os.environ', {**ENV, **env}):
            return DNSSync()

    def validate(self, discover=False, **env):
        with patch.dict('os.environ', {**ENV, **env}):
            return DNSSync().validate_config(discover)

    def test_every_list_has_the_same_settings(self):
        root = Path(__file__).parent
        known = set(re.findall(r"(?:getenv|env_int)\('(\w+)'", (root / 'sync.py').read_text('utf-8')))
        for name in ('README.md', 'docker-compose.yml', '.env.example'):
            with self.subTest(name):
                listed = re.findall(r'\b(?:OPNSENSE|TECHNITIUM|DNS|SYNC|LOG|STATIC|DASHBOARD)_[A-Z_]+', (root / name).read_text('utf-8'))
                self.assertEqual(set(listed), known)

    def test_static_entries(self):
        syncer = self.build(STATIC_ENTRIES='NAS.home.arpa.=192.168.1.10, bad=999.1.1.1,v6=fe80::1,printer 10.0.0.7,,'
                                           'my printer=10.0.0.7,küche=10.0.0.7,.=10.0.0.7, * = 10.0.0.5,@=10.0.0.5,.web_1.my-apps=10.0.0.6')
        with self.assertLogs('sync', 'WARNING') as logs:
            entries = syncer.parse_static_entries()
        self.assertEqual(entries, [
            DnsEntry('nas', '192.168.1.10', ''), DnsEntry('*', '10.0.0.5', ''),
            DnsEntry('@', '10.0.0.5', ''), DnsEntry('web_1.my-apps', '10.0.0.6', ''),
        ])
        self.assertEqual(len(logs.records), 6)

    def test_dns_zone_normalised(self):
        self.assertEqual(self.build(DNS_ZONE=' Home.Arpa. ').dns_zone, 'home.arpa')

    def test_verify_ssl_values(self):
        for value, expected in (('true', True), ('1', True), (' Yes ', True), ('on', True), ('false', False), ('0', False), ('', False)):
            syncer = self.build(OPNSENSE_VERIFY_SSL=value)
            syncer.initialize()
            self.assertEqual(syncer.opnsense.verify_ssl, expected, value)
            self.assertEqual((syncer.technitium.base_url, syncer.technitium.token), ('http://technitium.test:5380', 'tok'))

    def test_valid_config(self):
        with patch.dict('os.environ', {**ENV, 'DASHBOARD_PORT': '8080'}):
            syncer = DNSSync()
            self.assertTrue(syncer.validate_config())
        self.assertEqual(syncer.sync_interval, 5)
        self.assertEqual(syncer.dashboard_port, 8080)

    def test_bad_interval(self):
        with self.assertRaisesRegex(ValueError, 'SYNC_INTERVAL_MINUTES'):
            self.validate(SYNC_INTERVAL_MINUTES='abc')
        with self.assertRaisesRegex(ValueError, 'SYNC_INTERVAL_MINUTES'):
            self.validate(SYNC_INTERVAL_MINUTES='0')

    def test_bad_port(self):
        with self.assertRaisesRegex(ValueError, 'DASHBOARD_PORT'):
            self.validate(DASHBOARD_PORT='70000')
        with self.assertRaisesRegex(ValueError, 'DASHBOARD_PORT'):
            self.validate(DASHBOARD_PORT='x')

    def test_missing_keys(self):
        for name in ('OPNSENSE_API_KEY', 'OPNSENSE_API_SECRET', 'TECHNITIUM_TOKEN'):
            with self.assertLogs('sync', 'ERROR'):
                self.assertFalse(self.validate(**{name: ''}))
        self.assertTrue(self.validate(discover=True, TECHNITIUM_TOKEN=''))

    def test_unknown_log_level_falls_back_to_info(self):
        root = logging.getLogger()
        self.addCleanup(root.setLevel, root.level)
        with self.assertLogs('sync', 'WARNING'):
            self.build(LOG_LEVEL='FOO')
        self.assertEqual(root.level, logging.INFO)
        self.build(LOG_LEVEL='warning')
        self.assertEqual(root.level, logging.WARNING)


class SyncTestBase(unittest.TestCase):

    def setUp(self):
        with patch.dict('os.environ', ENV):
            self.syncer = DNSSync()
        self.syncer.initialize()
        self.opn = self.syncer.opnsense
        self.opn.get_dhcp_leases = MagicMock(return_value=[])
        self.opn.get_static_mappings = MagicMock(side_effect=mark_reached(self.opn, []))
        self.tech = create_autospec(TechnitiumAPI, instance=True)
        self.tech.zone_exists.return_value = True
        self.tech.get_a_records.return_value = {}
        self.tech.add_record.return_value = True
        self.tech.update_record.return_value = True
        self.tech.delete_record.return_value = True
        self.syncer.technitium = self.tech

    def assert_no_mutations(self):
        for name in ('create_zone', 'add_record', 'update_record', 'delete_record'):
            getattr(self.tech, name).assert_not_called()


class TestSync(SyncTestBase):

    def test_only_what_changed_is_written(self):
        note, foreign = 'managed-by:opnsense-sync - work phone', [{'ip': '10.0.0.9', 'comments': 'managed-by:me'}]
        self.opn.get_dhcp_leases.return_value = [
            DnsEntry('multi', '10.0.0.7', ''), DnsEntry('own', '10.0.0.7', ''),
            DnsEntry('same', '10.0.0.1', ''), DnsEntry('phone', '10.0.0.21', ''), DnsEntry('new', '10.0.0.3', '')]
        self.tech.get_a_records.return_value = {
            'multi': managed('10.0.0.1') + managed('10.0.0.2'), 'own': foreign, 'ns': foreign, '@': [{'ip': '10.0.0.9', 'comments': ''}],
            'same': managed('10.0.0.1'), 'phone': [{'ip': '10.0.0.20', 'comments': note}], 'mail': [{'ip': '10.0.0.9', 'comments': note}]}
        self.assertTrue(self.syncer.sync())
        self.tech.add_record.assert_called_once_with('home.arpa', 'new', '10.0.0.3')
        self.tech.update_record.assert_called_once_with('home.arpa', 'phone', '10.0.0.21', '10.0.0.20', note)
        self.tech.delete_record.assert_called_once_with('home.arpa', 'mail', '10.0.0.9')
        status = sync_state.to_dict()
        self.assertNotIn(ENV['TECHNITIUM_TOKEN'], str(status))
        self.assertEqual([status[k] for k in ('records_added', 'records_updated', 'records_deleted', 'total_records')], [1, 1, 1, 3])
        self.assertEqual(status['current_entries'][0], {'hostname': 'new', 'ip': '10.0.0.3', 'fqdn': 'new.home.arpa'})
        self.assertTrue(status['last_sync_success'])

    def test_no_leases_delete_nothing(self):
        self.tech.get_a_records.return_value = {'old': managed('10.0.0.1')}
        self.assertTrue(self.syncer.sync())
        self.assert_no_mutations()
        self.syncer.static_entries_str = 'wpad=192.168.1.10'
        self.opn.get_static_mappings.side_effect = mark_reached(self.opn, [DnsEntry('fw', '10.0.0.254', 'home.arpa.')])
        self.assertTrue(self.syncer.sync())
        self.tech.delete_record.assert_not_called()
        self.assertEqual(self.tech.add_record.call_count, 2)

    def test_fetch_error_aborts(self):
        self.opn.get_dhcp_leases.side_effect = mark_reached(self.opn, [DnsEntry('laptop', '10.0.0.2', '')])
        self.tech.get_a_records.return_value = {'old': managed('10.0.0.1')}
        for name in ('get_static_mappings', 'get_dhcp_leases'):
            getattr(self.opn, name).side_effect = OPNsenseError(f'{name} down')
            sync_state.last_sync, sync_state.last_sync_success = None, True
            with self.assertLogs('sync', 'ERROR'):
                self.assertFalse(self.syncer.sync())
            self.assert_no_mutations()
            self.assertIn(f'{name} down', sync_state.last_error)
            self.assertFalse(sync_state.last_sync_success)
            self.assertIsNotNone(sync_state.last_sync)

    def test_technitium_read_error_aborts(self):
        self.syncer.technitium = TechnitiumAPI('http://technitium.test', 'tok')
        self.opn.get_dhcp_leases.return_value = [DnsEntry('laptop', '192.168.1.100', '')]
        responses = {
            '/zones/list': {'status': 'ok', 'response': {'zones': [{'name': 'Home.Arpa'}]}},
            '/zones/records/get': {'status': 'error', 'errorMessage': 'denied'},
        }
        with patch.object(self.syncer.technitium, '_api_call',
                          side_effect=lambda path, params=None: responses[path]) as mock_call:
            self.assertFalse(self.syncer.sync())
        self.assertEqual([c.args[0] for c in mock_call.call_args_list],
                         ['/zones/list', '/zones/records/get'])

    def test_lost_connection_ends_the_writes(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('a', '10.0.0.1', ''), DnsEntry('b', '10.0.0.2', '')]
        self.tech.add_record.side_effect = TechnitiumError('down')
        self.assertFalse(self.syncer.sync())
        self.tech.add_record.assert_called_once()

    def test_failed_writes_reported(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('new', '10.0.0.1', ''), DnsEntry('moved', '10.0.0.2', '')]
        self.tech.get_a_records.return_value = {'moved': managed('10.0.0.8'), 'old': managed('10.0.0.9')}
        for name in ('add_record', 'update_record', 'delete_record'):
            getattr(self.tech, name).return_value = False
        before = sync_state.error_count
        self.assertFalse(self.syncer.sync())
        status = sync_state.to_dict()
        self.assertFalse(status['last_sync_success'])
        self.assertEqual(status['error_count'], before + 3)
        self.assertIn('3', status['last_error'])
        self.assertEqual([status[k] for k in ('records_added', 'records_updated', 'records_deleted', 'total_records', 'current_entries')], [0, 0, 0, 0, []])
        self.tech.delete_record.assert_called_once_with('home.arpa', 'old', '10.0.0.9')

    def test_unmanaged_names_stay(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('printer', '192.168.1.51', ''), DnsEntry('nas', '10.0.0.5', '')]
        # nas is an alias (CNAME) made by hand
        self.tech.get_a_records.return_value = {
            'printer': [{'ip': '192.168.1.50', 'comments': ''}], 'nas': [{'ip': 'server.home.arpa', 'comments': ''}]}
        self.assertTrue(self.syncer.sync())
        self.assert_no_mutations()
        self.assertEqual(sync_state.current_entries, [])

    def test_multiple_a_records_skipped(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('laptop', '192.168.1.3', '')]
        self.tech.get_a_records.return_value = {
            'laptop': managed('192.168.1.1') + managed('192.168.1.2'),
            'stale': managed('192.168.1.8') + managed('192.168.1.9'),
        }
        self.assertTrue(self.syncer.sync())
        self.assert_no_mutations()

    def test_wpad_from_lease_ignored(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('wpad', '10.0.0.66', '')]
        self.syncer.sync()
        self.assert_no_mutations()

    def test_collision_manual_beats_static_beats_dhcp(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('a', '10.0.0.1', ''), DnsEntry('b', '10.0.0.1', '')]
        self.opn.get_static_mappings.side_effect = mark_reached(
            self.opn, [DnsEntry('a', '10.0.0.2', ''), DnsEntry('b', '10.0.0.2', '')])
        self.syncer.static_entries_str = 'b=10.0.0.3'
        self.syncer.sync()
        self.assertEqual({(e['hostname'], e['ip']) for e in sync_state.current_entries},
                         {('a', '10.0.0.2'), ('b', '10.0.0.3')})

    def test_foreign_zone_entries_skipped(self):
        self.opn.get_static_mappings.side_effect = mark_reached(self.opn, [DnsEntry('other', '10.0.0.1', 'lab.home.arpa')])
        self.syncer.static_entries_str = 'nas=10.0.0.9'
        self.syncer.sync()
        self.tech.add_record.assert_called_once_with('home.arpa', 'nas', '10.0.0.9')

    def test_missing_zone_is_created(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('laptop', '192.168.1.100', '')]
        self.tech.zone_exists.return_value = False
        self.assertTrue(self.syncer.sync())
        self.tech.create_zone.assert_called_once_with('home.arpa')
        self.tech.create_zone.return_value = False
        self.tech.add_record.reset_mock()
        self.assertFalse(self.syncer.sync())
        self.assertIn('home.arpa', sync_state.last_error)
        self.tech.add_record.assert_not_called()

    def test_all_endpoints_404_is_failure(self):
        self.syncer.opnsense = OPNsenseAPI('https://opnsense.test', 'key', 'secret')
        self.syncer.opnsense.endpoint_reached = True  # from the sync before
        with patch.object(self.syncer.opnsense.session, 'request', return_value=make_response(404)):
            self.assertFalse(self.syncer.sync())
        self.assertIn('404', sync_state.last_error)
        self.assert_no_mutations()

    def test_stop_requested_not_counted_as_error(self):
        self.tech.get_a_records.side_effect = TechnitiumError('Abbruch angefordert')
        sync_state.last_sync_success = True
        errors = sync_state.error_count
        self.syncer._stop.set()
        self.assertFalse(self.syncer.sync())
        self.assertEqual(sync_state.error_count, errors)
        self.assertTrue(sync_state.last_sync_success)
        self.assert_no_mutations()

    def test_dhcp_source_updated_without_entries(self):
        sync_state.dhcp_source = 'KEA'
        self.syncer.sync()
        self.assertEqual(sync_state.dhcp_source, 'none')


class TestRun(SyncTestBase):

    def run_exit_code(self, *argv):
        self.syncer._stop.set()  # a lost argument fails here instead of starting the loop
        with patch.dict('os.environ', ENV), patch.object(self.syncer, 'initialize'), patch('sync.DNSSync', return_value=self.syncer), \
             patch('sys.argv', ['sync.py', *argv]), self.assertRaises(SystemExit) as ctx:
            main()
        return ctx.exception.code

    def test_exit_codes(self):
        for ok, code in ((True, 0), (False, 1)):
            with patch.object(self.syncer, 'sync', return_value=ok):
                self.assertEqual(self.run_exit_code('--once'), code)
        with patch.object(self.syncer, 'validate_config', side_effect=ValueError('x')):
            self.assertEqual(self.run_exit_code(), 1)

    def test_discover_does_not_sync(self):
        root = logging.getLogger()
        self.addCleanup(root.setLevel, root.level)
        with patch.object(self.syncer, 'sync') as mock_sync, patch.object(self.opn, 'discover_endpoints') as mock_discover:
            self.assertEqual(self.run_exit_code('--discover'), 0)
        mock_sync.assert_not_called()
        mock_discover.assert_called_once()

    def test_loop_waits_a_minute_after_failure(self):
        self.syncer._stop = MagicMock()
        self.syncer._stop.is_set.side_effect = [False, False, True]
        with patch.dict('os.environ', ENV), patch.object(self.syncer, 'initialize'), patch('sync.signal.signal'), \
             patch.object(self.syncer, 'sync', side_effect=[True, False]):
            self.syncer.run()
        self.assertEqual([c.args[0] for c in self.syncer._stop.wait.call_args_list], [300, 60])


class TestDashboard(unittest.TestCase):

    def setUp(self):
        saved = (sync_state.last_sync, sync_state.last_sync_success)

        def restore():
            sync_state.last_sync, sync_state.last_sync_success = saved
        self.addCleanup(restore)
        self.client = create_dashboard_app(5).test_client()

    def test_pages(self):
        page = self.client.get('/')
        self.assertEqual(page.status_code, 200)
        self.assertNotIn('<script src', page.text)  # must work without internet
        logging.getLogger().handle(logging.makeLogRecord({'msg': 'boom', 'levelname': 'ERROR', 'levelno': logging.ERROR}))
        entry = self.client.get('/api/logs').get_json()[0]
        self.assertEqual((entry['level'], entry['message']), ('ERROR', 'boom'))
        with self.client.get('/logo.png') as logo:
            self.assertEqual((logo.status_code, logo.mimetype), (200, 'image/png'))
        status = self.client.get('/api/status').get_json()
        self.assertIn('last_sync', status)
        self.assertFalse([k for k in status if 'token' in k or 'secret' in k or 'lock' in k])

    def test_health(self):
        sync_state.last_sync = None
        sync_state.last_sync_success = False
        self.assertEqual(self.client.get('/health').status_code, 200)
        sync_state.last_sync = datetime.now(timezone.utc).isoformat()
        sync_state.last_sync_success = True
        self.assertEqual(self.client.get('/health').status_code, 200)
        sync_state.last_sync_success = False
        response = self.client.get('/health')
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()['status'], 'error')
        sync_state.last_sync_success = True
        for minutes, code in ((14, 200), (16, 503)):
            sync_state.last_sync = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
            self.assertEqual(self.client.get('/health').status_code, code)


class TestLogBuffer(unittest.TestCase):

    def test_capacity_and_fields(self):
        buffer = LogBuffer(capacity=3)
        for i in range(5):
            buffer.handle(logging.makeLogRecord({'msg': f'm{i}', 'levelname': 'INFO', 'levelno': logging.INFO}))
        logs = buffer.get_logs()
        self.assertEqual([entry['message'] for entry in logs], ['m4', 'm3', 'm2'])
        self.assertEqual(buffer.get_logs(1), logs[:1])
        # with offset, so the browser can show local time
        self.assertEqual(datetime.fromisoformat(logs[0]['time']).utcoffset(), timedelta(0))

    def test_exception_text_included(self):
        buffer = LogBuffer()
        try:
            raise RuntimeError('boom')
        except RuntimeError:
            record = logging.getLogger('sync').makeRecord('sync', logging.ERROR, __file__, 1, 'failed', (), sys.exc_info())
        buffer.handle(record)
        self.assertIn('RuntimeError: boom', buffer.get_logs()[0]['message'])


if __name__ == '__main__':
    unittest.main()
