#!/usr/bin/env python3

import logging
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import requests

from sync import (
    TechnitiumAPI, OPNsenseAPI, DNSSync, DnsEntry, LogBuffer, MANAGED_COMMENT,
    OPNsenseError, TechnitiumError, create_dashboard_app, sync_state, valid_ipv4,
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
}


def mark_reached(api, result):
    def side_effect(*_):
        api.endpoint_reached = True
        return result
    return side_effect


def make_response(status, url='http://test/api/x'):
    response = requests.Response()
    response.status_code = status
    response.url = url
    response.reason = 'Reason'
    response._content = b'{"status": "ok"}'
    return response


class TestTechnitiumDeleteRecord(unittest.TestCase):
    """Verify delete_record sends ipAddress param for A records (root cause fix)."""

    def setUp(self):
        self.api = TechnitiumAPI('http://localhost:5380', 'test-token')

    @patch.object(TechnitiumAPI, '_api_call')
    def test_delete_a_record_sends_ipaddress(self, mock_call):
        mock_call.return_value = {'status': 'ok'}
        self.api.delete_record('home.arpa', 'printer', 'A', '192.168.1.50')
        mock_call.assert_called_once_with('/zones/records/delete', {
            'zone': 'home.arpa',
            'domain': 'printer.home.arpa',
            'type': 'A',
            'ipAddress': '192.168.1.50',
        })

    @patch.object(TechnitiumAPI, '_api_call')
    def test_delete_a_record_without_ip_no_ipaddress_param(self, mock_call):
        mock_call.return_value = {'status': 'ok'}
        self.api.delete_record('home.arpa', 'printer', 'A')
        mock_call.assert_called_once_with('/zones/records/delete', {
            'zone': 'home.arpa',
            'domain': 'printer.home.arpa',
            'type': 'A',
        })


class TestTechnitiumAddRecord(unittest.TestCase):
    """Verify add_record sends ipAddress for A records and comments."""

    def setUp(self):
        self.api = TechnitiumAPI('http://localhost:5380', 'test-token')

    @patch.object(TechnitiumAPI, '_api_call')
    def test_add_a_record_sends_ipaddress(self, mock_call):
        mock_call.return_value = {'status': 'ok'}
        self.api.add_record('home.arpa', 'printer', 'A', '192.168.1.50', comments='test')
        mock_call.assert_called_once_with('/zones/records/add', {
            'zone': 'home.arpa',
            'domain': 'printer.home.arpa',
            'type': 'A',
            'ttl': 300,
            'ipAddress': '192.168.1.50',
            'comments': 'test',
        })


class TestTechnitiumUpdateRecord(unittest.TestCase):
    """Verify update_record uses native update API with ipAddress/newIpAddress."""

    def setUp(self):
        self.api = TechnitiumAPI('http://localhost:5380', 'test-token')

    @patch.object(TechnitiumAPI, '_api_call')
    def test_update_a_record_native_api(self, mock_call):
        mock_call.return_value = {'status': 'ok'}
        result = self.api.update_record(
            'home.arpa', 'printer', 'A', '192.168.1.51',
            old_value='192.168.1.50', comments=MANAGED_COMMENT
        )
        self.assertTrue(result)
        mock_call.assert_called_once_with('/zones/records/update', {
            'zone': 'home.arpa',
            'domain': 'printer.home.arpa',
            'type': 'A',
            'ipAddress': '192.168.1.50',
            'newIpAddress': '192.168.1.51',
            'ttl': 300,
            'comments': MANAGED_COMMENT,
        })

    @patch.object(TechnitiumAPI, '_api_call')
    def test_update_fallback_on_native_fail(self, mock_call):
        mock_call.side_effect = [
            {'status': 'error', 'errorMessage': 'fail'},
            {'status': 'ok'},
            {'status': 'ok'},
        ]
        result = self.api.update_record(
            'home.arpa', 'printer', 'A', '192.168.1.51',
            old_value='192.168.1.50', comments=MANAGED_COMMENT
        )
        self.assertTrue(result)
        self.assertEqual(mock_call.call_count, 3)

    @patch.object(TechnitiumAPI, '_api_call')
    def test_update_fallback_delete_fails_skips_add(self, mock_call):
        mock_call.side_effect = [
            {'status': 'error', 'errorMessage': 'fail'},
            {'status': 'error', 'errorMessage': 'fail'},
        ]
        result = self.api.update_record('home.arpa', 'printer', 'A', '192.168.1.51', old_value='192.168.1.50')
        self.assertFalse(result)
        self.assertEqual([c.args[0] for c in mock_call.call_args_list],
                         ['/zones/records/update', '/zones/records/delete'])

    @patch.object(TechnitiumAPI, '_api_call')
    def test_update_without_old_value_refused(self, mock_call):
        self.assertFalse(self.api.update_record('home.arpa', 'printer', 'A', '192.168.1.51'))
        mock_call.assert_not_called()


class TestGetARecords(unittest.TestCase):
    """Verify get_a_records returns a list of ip/comments per name."""

    def setUp(self):
        self.api = TechnitiumAPI('http://localhost:5380', 'test-token')

    @patch.object(TechnitiumAPI, 'get_records')
    def test_returns_ip_and_comments(self, mock_get):
        mock_get.return_value = [
            {
                'type': 'A',
                'name': 'printer.home.arpa',
                'rData': {'ipAddress': '192.168.1.50'},
                'comments': MANAGED_COMMENT,
            },
            {
                'type': 'A',
                'name': 'nas.home.arpa',
                'rData': {'ipAddress': '192.168.1.10'},
            },
            {
                'type': 'NS',
                'name': 'home.arpa',
                'rData': {'nameServer': 'ns1'},
            },
        ]
        result = self.api.get_a_records('home.arpa')
        self.assertEqual(result, {
            'printer': [{'ip': '192.168.1.50', 'comments': MANAGED_COMMENT}],
            'nas': [{'ip': '192.168.1.10', 'comments': ''}],
        })

    @patch.object(TechnitiumAPI, '_api_call')
    def test_get_records_error_raises(self, mock_call):
        mock_call.return_value = {'status': 'error', 'errorMessage': 'denied'}
        with self.assertRaises(TechnitiumError):
            self.api.get_records('home.arpa')
        with self.assertRaises(TechnitiumError):
            self.api.list_zones()


class TestBombproofDeletion(unittest.TestCase):
    """Verify only managed records are deleted."""

    @patch.dict('os.environ', {
        'OPNSENSE_URL': 'https://opnsense.test',
        'OPNSENSE_API_KEY': 'key',
        'OPNSENSE_API_SECRET': 'secret',
        'TECHNITIUM_URL': 'http://technitium.test:5380',
        'TECHNITIUM_TOKEN': 'tok',
        'DNS_ZONE': 'home.arpa',
        'SYNC_INTERVAL_MINUTES': '5',
        'DASHBOARD_ENABLED': 'false',
    })
    def test_unmanaged_records_not_deleted(self):
        syncer = DNSSync()
        syncer.initialize()

        with patch.object(syncer.opnsense, 'get_dhcp_leases') as mock_dhcp, \
             patch.object(syncer.opnsense, 'get_static_mappings') as mock_static, \
             patch.object(syncer.technitium, 'zone_exists') as mock_zone_exists, \
             patch.object(syncer.technitium, 'get_a_records') as mock_get_a, \
             patch.object(syncer.technitium, 'add_record') as mock_add, \
             patch.object(syncer.technitium, 'delete_record') as mock_delete:

            mock_dhcp.return_value = [DnsEntry('laptop', '192.168.1.100', '')]
            mock_static.return_value = []
            mock_zone_exists.return_value = True
            mock_get_a.return_value = {
                'laptop': [{'ip': '192.168.1.100', 'comments': MANAGED_COMMENT}],
                'manual-record': [{'ip': '10.0.0.1', 'comments': ''}],
                'old-managed': [{'ip': '192.168.1.200', 'comments': MANAGED_COMMENT}],
            }
            mock_add.return_value = True
            mock_delete.return_value = True

            result = syncer.sync()
            self.assertTrue(result)

            mock_delete.assert_called_once_with('home.arpa', 'old-managed', 'A', '192.168.1.200')
            mock_add.assert_not_called()

    @patch.dict('os.environ', {
        'OPNSENSE_URL': 'https://opnsense.test',
        'OPNSENSE_API_KEY': 'key',
        'OPNSENSE_API_SECRET': 'secret',
        'TECHNITIUM_URL': 'http://technitium.test:5380',
        'TECHNITIUM_TOKEN': 'tok',
        'DNS_ZONE': 'home.arpa',
        'SYNC_INTERVAL_MINUTES': '5',
        'DASHBOARD_ENABLED': 'false',
    })
    def test_empty_fetch_skips_deletes(self):
        syncer = DNSSync()
        syncer.initialize()

        with patch.object(syncer.opnsense, 'get_dhcp_leases') as mock_dhcp, \
             patch.object(syncer.opnsense, 'get_static_mappings') as mock_static, \
             patch.object(syncer.technitium, 'zone_exists') as mock_zone_exists, \
             patch.object(syncer.technitium, 'get_a_records') as mock_get_a, \
             patch.object(syncer.technitium, 'delete_record') as mock_delete:

            mock_dhcp.return_value = []
            mock_static.side_effect = mark_reached(syncer.opnsense, [])
            mock_zone_exists.return_value = True
            mock_get_a.return_value = {
                'old-record': [{'ip': '192.168.1.200', 'comments': MANAGED_COMMENT}],
            }

            result = syncer.sync()
            self.assertTrue(result)
            mock_delete.assert_not_called()


class TestDeleteListPreservesIP(unittest.TestCase):
    """Verify the delete call includes ipAddress from current_records."""

    @patch.dict('os.environ', {
        'OPNSENSE_URL': 'https://opnsense.test',
        'OPNSENSE_API_KEY': 'key',
        'OPNSENSE_API_SECRET': 'secret',
        'TECHNITIUM_URL': 'http://technitium.test:5380',
        'TECHNITIUM_TOKEN': 'tok',
        'DNS_ZONE': 'home.arpa',
        'SYNC_INTERVAL_MINUTES': '5',
        'DASHBOARD_ENABLED': 'false',
    })
    def test_delete_passes_ip(self):
        syncer = DNSSync()
        syncer.initialize()

        with patch.object(syncer.opnsense, 'get_dhcp_leases') as mock_dhcp, \
             patch.object(syncer.opnsense, 'get_static_mappings') as mock_static, \
             patch.object(syncer.technitium, 'zone_exists') as mock_zone_exists, \
             patch.object(syncer.technitium, 'get_a_records') as mock_get_a, \
             patch.object(syncer.technitium, 'add_record') as mock_add, \
             patch.object(syncer.technitium, 'delete_record') as mock_delete:

            mock_dhcp.return_value = [DnsEntry('keep', '192.168.1.1', '')]
            mock_static.return_value = []
            mock_zone_exists.return_value = True
            mock_get_a.return_value = {
                'keep': [{'ip': '192.168.1.1', 'comments': MANAGED_COMMENT}],
                'stale': [{'ip': '192.168.1.99', 'comments': MANAGED_COMMENT}],
            }
            mock_add.return_value = True
            mock_delete.return_value = True

            syncer.sync()

            mock_delete.assert_called_once_with('home.arpa', 'stale', 'A', '192.168.1.99')


class TestUpdatePassesOldIP(unittest.TestCase):
    """Verify update passes old_value for native update API."""

    @patch.dict('os.environ', {
        'OPNSENSE_URL': 'https://opnsense.test',
        'OPNSENSE_API_KEY': 'key',
        'OPNSENSE_API_SECRET': 'secret',
        'TECHNITIUM_URL': 'http://technitium.test:5380',
        'TECHNITIUM_TOKEN': 'tok',
        'DNS_ZONE': 'home.arpa',
        'SYNC_INTERVAL_MINUTES': '5',
        'DASHBOARD_ENABLED': 'false',
    })
    def test_update_passes_old_and_new_ip(self):
        syncer = DNSSync()
        syncer.initialize()

        with patch.object(syncer.opnsense, 'get_dhcp_leases') as mock_dhcp, \
             patch.object(syncer.opnsense, 'get_static_mappings') as mock_static, \
             patch.object(syncer.technitium, 'zone_exists') as mock_zone_exists, \
             patch.object(syncer.technitium, 'get_a_records') as mock_get_a, \
             patch.object(syncer.technitium, 'update_record') as mock_update:

            mock_dhcp.return_value = [DnsEntry('printer', '192.168.1.51', '')]
            mock_static.return_value = []
            mock_zone_exists.return_value = True
            mock_get_a.return_value = {
                'printer': [{'ip': '192.168.1.50', 'comments': MANAGED_COMMENT}],
            }
            mock_update.return_value = True

            syncer.sync()

            mock_update.assert_called_once_with(
                'home.arpa', 'printer', 'A', '192.168.1.51',
                old_value='192.168.1.50', comments=MANAGED_COMMENT
            )


class TestTokenMasking(unittest.TestCase):
    """Verify token is not leaked in error messages."""

    def test_api_call_masks_token_in_error(self):
        api = TechnitiumAPI('http://technitium.test', 'super-secret-token')
        error = requests.exceptions.ConnectionError('failed: /api/zones/list?token=super-secret-token')
        with patch.object(api.session, 'get', side_effect=error):
            with self.assertRaises(TechnitiumError) as ctx:
                api._api_call('/zones/list', retries=1)
        self.assertNotIn('super-secret-token', str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_4xx_not_retried_and_encoded_token_masked(self):
        api = TechnitiumAPI('http://technitium.test', 'a+b/c')
        response = make_response(400, 'http://technitium.test/api/zones/list?token=a%2Bb%2Fc')
        with patch.object(api.session, 'get', return_value=response) as mock_get, \
             patch('sync.time.sleep') as mock_sleep:
            with self.assertRaises(TechnitiumError) as ctx:
                api._api_call('/zones/list')
        self.assertEqual(mock_get.call_count, 1)
        mock_sleep.assert_not_called()
        self.assertNotIn('a%2Bb%2Fc', str(ctx.exception))
        self.assertIn('***', str(ctx.exception))

    def test_stop_event_aborts_backoff(self):
        stop = threading.Event()
        stop.set()
        api = TechnitiumAPI('http://technitium.test', 'tok', stop=stop)
        with patch.object(api.session, 'get', return_value=make_response(500)) as mock_get:
            with self.assertRaisesRegex(TechnitiumError, 'Abbruch'):
                api._api_call('/zones/list', retries=3)
        self.assertEqual(mock_get.call_count, 1)

    def test_5xx_retried(self):
        api = TechnitiumAPI('http://technitium.test', 'tok')
        with patch.object(api.session, 'get', return_value=make_response(500)) as mock_get, \
             patch('sync.time.sleep'):
            with self.assertRaises(TechnitiumError):
                api._api_call('/zones/list', retries=3)
        self.assertEqual(mock_get.call_count, 3)

    def test_params_not_mutated(self):
        api = TechnitiumAPI('http://technitium.test', 'tok')
        params = {'zone': 'home.arpa'}
        with patch.object(api.session, 'get', return_value=make_response(200)):
            api._api_call('/zones/list', params)
        self.assertEqual(params, {'zone': 'home.arpa'})

    def test_mutation_returns_false_on_transport_error(self):
        api = TechnitiumAPI('http://technitium.test', 'tok')
        with patch.object(api, '_api_call', side_effect=TechnitiumError('down')):
            self.assertFalse(api.delete_record('home.arpa', 'x', 'A', '10.0.0.1'))


class TestDnsmasqEndpoint(unittest.TestCase):
    """Verify Dnsmasq uses corrected endpoint path."""

    def test_dnsmasq_endpoint_path(self):
        api = OPNsenseAPI('https://test', 'key', 'secret')
        with patch.object(api, '_try_endpoint', return_value=None) as mock_try:
            api._get_dnsmasq_leases()
            mock_try.assert_called_once_with('/api/dnsmasq/leases/search')


class TestOPNsenseErrors(unittest.TestCase):
    """Fetch failures must raise, only 404 means endpoint absent."""

    def setUp(self):
        self.api = OPNsenseAPI('https://opnsense.test', 'key', 'secret')

    def test_get_404_returns_none(self):
        with patch.object(self.api.session, 'get', return_value=make_response(404)):
            self.assertIsNone(self.api._get('/api/kea/leases/search'))

    def test_get_401_raises(self):
        with patch.object(self.api.session, 'get', return_value=make_response(401)):
            with self.assertRaises(OPNsenseError):
                self.api._get('/api/kea/leases/search')

    def test_get_timeout_raises(self):
        with patch.object(self.api.session, 'get', side_effect=requests.exceptions.Timeout('timeout')):
            with self.assertRaises(OPNsenseError):
                self.api._get('/api/kea/leases/search')

    def test_post_5xx_raises(self):
        with patch.object(self.api.session, 'post', return_value=make_response(500)):
            with self.assertRaises(OPNsenseError):
                self.api._post_search('/api/kea/dhcpv4/search_reservation')

    def test_dhcp_lease_error_propagates(self):
        with patch.object(self.api, '_try_endpoint', side_effect=OPNsenseError('down')):
            with self.assertRaises(OPNsenseError):
                self.api.get_dhcp_leases()

    def test_unbound_overrides_filtering(self):
        rows = [
            {'hostname': 'a', 'domain': 'home.arpa', 'rr': 'A', 'server': ''},
            {'hostname': 'b', 'domain': 'home.arpa', 'server': '10.0.0.2', 'enabled': '0'},
            {'hostname': 'c', 'domain': 'home.arpa', 'server': '10.0.0.3', 'enabled': '1'},
        ]
        with patch.object(self.api, '_try_endpoint', return_value={'rows': rows}):
            entries = self.api._get_unbound_host_overrides()
        self.assertEqual(entries, [DnsEntry('c', '10.0.0.3', 'home.arpa')])

    def test_unbound_non_a_override_skipped_quietly(self):
        rows = [{'hostname': 'v6', 'domain': 'home.arpa', 'rr': 'AAAA', 'server': 'fe80::1'}]
        with patch.object(self.api, '_try_endpoint', return_value={'rows': rows}):
            with self.assertNoLogs('sync', 'WARNING'):
                self.assertEqual(self.api._get_unbound_host_overrides(), [])

    def test_kea_reservation_ignores_description(self):
        rows = [{'ip_address': '10.0.0.4', 'description': 'Office Printer'}]
        with patch.object(self.api, '_post_search', return_value={'rows': rows}):
            self.assertEqual(self.api._get_kea_reservations(), [])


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

    def test_parse_static_entries_validates(self):
        env = {**ENV, 'STATIC_ENTRIES': 'nas=192.168.1.10, bad=999.1.1.1,v6=fe80::1,My_Host.lan=10.0.0.5,___=10.0.0.6'}
        with patch.dict('os.environ', env):
            syncer = DNSSync()
        self.assertEqual(syncer.parse_static_entries(), [
            DnsEntry('nas', '192.168.1.10', ''),
            DnsEntry('my-host', '10.0.0.5', ''),
        ])


class TestConfig(unittest.TestCase):

    def build(self, **env):
        with patch.dict('os.environ', {**ENV, **env}):
            return DNSSync()

    def validate(self, discover=False, **env):
        with patch.dict('os.environ', {**ENV, **env}):
            return DNSSync().validate_config(discover)

    def test_dns_zone_normalised(self):
        self.assertEqual(self.build(DNS_ZONE=' Home.Arpa. ').dns_zone, 'home.arpa')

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

    def test_discover_needs_no_token(self):
        self.assertTrue(self.validate(discover=True, TECHNITIUM_TOKEN=''))
        with self.assertLogs('sync', 'ERROR'):
            self.assertFalse(self.validate(TECHNITIUM_TOKEN=''))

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
        self.tech = MagicMock()
        self.tech.zone_exists.return_value = True
        self.tech.get_a_records.return_value = {}
        self.tech.add_record.return_value = True
        self.tech.update_record.return_value = True
        self.tech.delete_record.return_value = True
        self.syncer.technitium = self.tech

    def assert_no_mutations(self):
        for name in ('create_zone', 'add_record', 'update_record', 'delete_record'):
            getattr(self.tech, name).assert_not_called()


class TestSyncSafety(SyncTestBase):

    def test_lease_fetch_error_aborts(self):
        self.opn.get_dhcp_leases.side_effect = OPNsenseError('opnsense down')
        self.tech.get_a_records.return_value = {
            'old': [{'ip': '10.0.0.1', 'comments': MANAGED_COMMENT}],
        }
        self.assertFalse(self.syncer.sync())
        self.assert_no_mutations()
        self.assertIn('opnsense down', sync_state.last_error)
        self.assertFalse(sync_state.last_sync_success)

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

    def test_unmanaged_record_not_updated(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('printer', '192.168.1.51', '')]
        self.tech.get_a_records.return_value = {'printer': [{'ip': '192.168.1.50', 'comments': ''}]}
        self.assertTrue(self.syncer.sync())
        self.assert_no_mutations()

    def test_multiple_a_records_skipped(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('laptop', '192.168.1.3', '')]
        self.tech.get_a_records.return_value = {
            'laptop': [
                {'ip': '192.168.1.1', 'comments': MANAGED_COMMENT},
                {'ip': '192.168.1.2', 'comments': MANAGED_COMMENT},
            ],
            'stale': [
                {'ip': '192.168.1.8', 'comments': MANAGED_COMMENT},
                {'ip': '192.168.1.9', 'comments': MANAGED_COMMENT},
            ],
        }
        self.assertTrue(self.syncer.sync())
        self.assert_no_mutations()

    def test_zone_create_failure_recorded(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('laptop', '192.168.1.100', '')]
        self.tech.zone_exists.return_value = False
        self.tech.create_zone.return_value = False
        self.assertFalse(self.syncer.sync())
        self.assertFalse(sync_state.last_sync_success)
        self.assertIn('home.arpa', sync_state.last_error)
        for name in ('add_record', 'update_record', 'delete_record'):
            getattr(self.tech, name).assert_not_called()

    def test_all_endpoints_404_is_failure(self):
        self.syncer.opnsense = OPNsenseAPI('https://opnsense.test', 'key', 'secret')
        with patch.object(self.syncer.opnsense, '_request', return_value=None):
            self.assertFalse(self.syncer.sync())
        self.assertIn('404', sync_state.last_error)
        self.assert_no_mutations()

    def test_stop_requested_not_counted_as_error(self):
        self.opn.get_dhcp_leases.return_value = [DnsEntry('laptop', '192.168.1.100', '')]
        self.tech.get_a_records.side_effect = TechnitiumError('Abbruch angefordert')
        sync_state.last_sync_success = True
        errors = sync_state.error_count
        self.syncer._stop.set()
        self.assertFalse(self.syncer.sync())
        self.assertEqual(sync_state.error_count, errors)
        self.assertTrue(sync_state.last_sync_success)
        self.assert_no_mutations()

    def test_works_without_validate_config(self):
        self.assertEqual(self.syncer.sync_interval, 5)
        self.assertEqual(self.syncer.dashboard_port, 8099)

    def test_foreign_zone_entries_skipped(self):
        self.opn.get_static_mappings.side_effect = mark_reached(self.opn, [DnsEntry('other', '10.0.0.1', 'other.lan')])
        self.syncer.sync()
        self.assert_no_mutations()

    def test_dhcp_source_updated_without_entries(self):
        sync_state.dhcp_source = 'KEA'
        self.syncer.sync()
        self.assertEqual(sync_state.dhcp_source, 'none')


class TestDashboard(unittest.TestCase):

    def setUp(self):
        saved = (sync_state.last_sync, sync_state.last_sync_success)

        def restore():
            sync_state.last_sync, sync_state.last_sync_success = saved
        self.addCleanup(restore)
        self.client = create_dashboard_app(5).test_client()

    def test_index_and_status(self):
        self.assertEqual(self.client.get('/').status_code, 200)
        status = self.client.get('/api/status').get_json()
        self.assertFalse([k for k in status if 'token' in k or 'secret' in k])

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
        sync_state.last_sync = (datetime.now(timezone.utc) - timedelta(minutes=16)).isoformat()
        self.assertEqual(self.client.get('/health').status_code, 503)


class TestLogBuffer(unittest.TestCase):

    def test_capacity_and_fields(self):
        buffer = LogBuffer(capacity=3)
        for i in range(5):
            buffer.handle(logging.makeLogRecord({'msg': f'm{i}', 'levelname': 'INFO', 'levelno': logging.INFO}))
        logs = buffer.get_logs()
        self.assertEqual([entry['message'] for entry in logs], ['m4', 'm3', 'm2'])
        self.assertRegex(logs[0]['time'], r'^\d\d:\d\d:\d\d$')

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
