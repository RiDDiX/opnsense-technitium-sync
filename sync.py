#!/usr/bin/env python3

import os
import re
import sys
import time
import signal
import logging
import argparse
import ipaddress
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional
from dataclasses import dataclass, field
import requests
import urllib3
from urllib3.exceptions import InsecureRequestWarning

MANAGED_COMMENT = "managed-by:opnsense-sync"
REQUEST_TIMEOUT = (5, 30)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
log = logging.getLogger(__name__)


class OPNsenseError(Exception):
    pass


class TechnitiumError(Exception):
    pass


def valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def env_int(name: str, default: str, minimum: int, maximum: Optional[int] = None) -> int:
    raw = os.getenv(name, default)
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} muss eine Ganzzahl sein (ist: '{raw}')") from None
    if value < minimum or (maximum is not None and value > maximum):
        limit = f"{minimum}-{maximum}" if maximum is not None else f">= {minimum}"
        raise ValueError(f"{name} muss {limit} sein (ist: {value})")
    return value


@dataclass
class DnsEntry:
    hostname: str
    ip: str
    zone: str


@dataclass
class SyncState:
    last_sync: Optional[str] = None
    last_sync_success: bool = False
    next_sync: Optional[str] = None
    sync_count: int = 0
    error_count: int = 0
    last_error: Optional[str] = None
    records_added: int = 0
    records_updated: int = 0
    records_deleted: int = 0
    total_records: int = 0
    current_entries: List[Dict] = field(default_factory=list)
    dhcp_source: str = "unknown"
    opnsense_url: str = ""
    technitium_url: str = ""
    dns_zone: str = ""
    sync_interval: int = 5
    uptime_start: Optional[str] = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def to_dict(self) -> Dict:
        with self._lock:
            return {k: v for k, v in vars(self).items() if k != '_lock'}


class LogBuffer(logging.Handler):
    def __init__(self, capacity=200):
        super().__init__()
        self.buffer: deque = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self.setFormatter(logging.Formatter())

    def emit(self, record):
        message = record.getMessage()
        if record.exc_info:
            message += '\n' + self.formatter.formatException(record.exc_info)
        entry = {
            'time': datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            'level': record.levelname,
            'message': message,
        }
        with self._lock:
            self.buffer.append(entry)

    def get_logs(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            return list(self.buffer)[-limit:][::-1]


sync_state = SyncState()
log_buffer = LogBuffer()
logging.getLogger().addHandler(log_buffer)


class OPNsenseAPI:
    SEARCH_BODY = {"current": 1, "rowCount": -1, "searchPhrase": "", "sort": {}}
    # label, path, IP field
    KEA = ("KEA Leases", "/api/kea/leases4/search", 'address')
    DNSMASQ = ("Dnsmasq Leases", "/api/dnsmasq/leases/search", 'address')
    ISC = ("ISC Leases", "/api/dhcpv4/leases/searchLease", 'address')
    RESERVATIONS = ("KEA Reservations", "/api/kea/dhcpv4/search_reservation", 'ip_address')
    OVERRIDES = ("Unbound Host Overrides", "/api/unbound/settings/search_host_override", 'server')
    
    def __init__(self, url: str, api_key: str, api_secret: str, verify_ssl: bool = False):
        self.base_url = url.rstrip('/')
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        self.session.auth = (api_key, api_secret)
        self._last_dhcp_source = 'none'
        self.endpoint_reached = False
        if not verify_ssl:
            urllib3.disable_warnings(InsecureRequestWarning)
            log.warning("OPNsense SSL-Zertifikatsprüfung deaktiviert (OPNSENSE_VERIFY_SSL=false)")

    def _request(self, method: str, path: str, body: Optional[Dict] = None) -> Optional[Dict]:
        try:
            response = self.session.request(
                method, f"{self.base_url}{path}", json=body, verify=self.verify_ssl, timeout=REQUEST_TIMEOUT
            )
            # 404: endpoint absent
            if response.status_code == 404:
                return None
            response.raise_for_status()
            data = response.json()
            self.endpoint_reached = True
            return data
        except (requests.exceptions.RequestException, ValueError) as e:
            raise OPNsenseError(f"OPNsense {method} {path} fehlgeschlagen: {e}") from e
    
    def _rows(self, path: str) -> Optional[List[Dict]]:
        data = self._request("POST", path, self.SEARCH_BODY)
        if data is None:
            return None
        if 'rows' not in data:
            raise OPNsenseError(f"OPNsense {path}: Antwort ohne 'rows'")
        return data['rows']
    
    def discover_endpoints(self):
        for _, path, _ in (self.KEA, self.DNSMASQ, self.ISC, self.RESERVATIONS, self.OVERRIDES):
            try:
                rows = self._rows(path)
            except OPNsenseError as e:
                log.info(str(e))
                continue
            log.info(f"{path} -> " + ("404" if rows is None else f"{len(rows)} rows, keys={list(rows[0]) if rows else []}"))
    
    @staticmethod
    def _usable(row: Dict) -> bool:
        # OPNsense also lists old leases of a DHCP server that is switched off; 0 = lease never ends
        if 0 < int(row.get('expire') or 0) < time.time():
            return False
        # only host overrides have these fields; up to 25.1 the type reads 'A (IPv4 address)'
        return (str(row.get('enabled', '1')) != '0'
                and str(row.get('rr') or 'A').split(' ')[0] == 'A'
                # a dot in the name means a sub-domain, not a host in this zone
                and not ('rr' in row and '.' in str(row.get('hostname'))))
    
    def _fetch(self, label: str, path: str, ip_field: str) -> List[DnsEntry]:
        rows = [row for row in self._rows(path) or [] if self._usable(row)]
        # sync() keeps the last entry per host name: newest lease last, reserved hosts after all others
        rows.sort(key=lambda row: (row.get('is_reserved') not in (None, '', '0', []) or row.get('type') == 'static',
                                   int(row.get('expire') or 0) - int(row.get('valid_lifetime') or 0), row.get('starts') or ''))
        entries = []
        for row in rows:
            hostname = self._sanitize_hostname(str(row.get('hostname') or ''))
            ip = str(row.get(ip_field) or '').strip()
            # IPv6 leases and hosts without a fixed address are normal, no warning
            if hostname and valid_ipv4(ip):
                entries.append(DnsEntry(hostname, ip, str(row.get('domain') or '').strip().lower()))
        if entries:
            log.info(f"{label}: {len(entries)} Einträge")
        return entries
    
    def get_dhcp_leases(self) -> List[DnsEntry]:
        # they can run side by side on different interfaces
        kea, dnsmasq, isc = self._fetch(*self.KEA), self._fetch(*self.DNSMASQ), self._fetch(*self.ISC)
        found = [name for name, entries in (("KEA", kea), ("Dnsmasq", dnsmasq), ("ISC", isc)) if entries]
        self._last_dhcp_source = " + ".join(found) or "none"
        return isc + dnsmasq + kea
    
    def get_static_mappings(self) -> List[DnsEntry]:
        # reservations stay in the config when Kea is switched off
        kea = (self._request("GET", "/api/kea/dhcpv4/get") or {}).get('dhcpv4', {}).get('general', {})
        reservations = [] if kea.get('enabled') == '0' else self._fetch(*self.RESERVATIONS)
        return reservations + self._fetch(*self.OVERRIDES)
    
    @staticmethod
    def _sanitize_hostname(hostname: str) -> str:
        label = hostname.split('.')[0].lower()
        return re.sub(r'[^a-z0-9]+', '-', label)[:63].strip('-')


class TechnitiumAPI:
    def __init__(self, url: str, token: str, stop: Optional[threading.Event] = None):
        self.base_url = url.rstrip('/')
        self.token = token
        self._stop = stop
        self.session = requests.Session()
    
    def _api_call(self, path: str, params: Optional[Dict] = None, retries: int = 3) -> Dict:
        url = f"{self.base_url}/api{path}"
        params = {**(params or {}), 'token': self.token}
        
        for attempt in range(retries):
            try:
                response = self.session.post(url, data=params, timeout=REQUEST_TIMEOUT)
                response.raise_for_status()
                return response.json()
            except (requests.exceptions.RequestException, ValueError) as e:
                failed = getattr(e, 'response', None)
                if failed is not None and failed.status_code < 500:
                    raise TechnitiumError(f"Technitium API Fehler: {e}") from None
                if attempt < retries - 1:
                    wait = 2 ** attempt
                    log.warning(f"Technitium API Fehler (Versuch {attempt + 1}/{retries}): {e}, retry in {wait}s")
                    if self._stop is None:
                        time.sleep(wait)
                    elif self._stop.wait(wait):
                        raise TechnitiumError("Abbruch angefordert")
                else:
                    raise TechnitiumError(f"Technitium API Fehler nach {retries} Versuchen: {e}") from None
    
    def list_zones(self) -> List[Dict]:
        result = self._api_call('/zones/list')
        if result.get('status') != 'ok':
            raise TechnitiumError(f"Konnte Zonen nicht abrufen: {result.get('errorMessage', 'unbekannt')}")
        return result.get('response', {}).get('zones', [])
    
    def zone_exists(self, zone_name: str) -> bool:
        zones = self.list_zones()
        return any(z.get('name', '').lower() == zone_name.lower() for z in zones)
    
    def create_zone(self, zone_name: str) -> bool:
        params = {
            'zone': zone_name,
            'type': 'Primary'
        }
        result = self._api_call('/zones/create', params)
        
        if result.get('status') == 'ok':
            log.info(f"Zone {zone_name} erstellt")
            return True
        else:
            log.error(f"Konnte Zone nicht erstellen: {result}")
            return False
    
    def get_records(self, zone_name: str) -> List[Dict]:
        params = {'zone': zone_name, 'domain': zone_name, 'listZone': 'true'}
        result = self._api_call('/zones/records/get', params)
        
        if result.get('status') != 'ok':
            raise TechnitiumError(f"Konnte Records nicht abrufen: {result.get('errorMessage', 'unbekannt')}")
        return result.get('response', {}).get('records', [])
    
    def get_a_records(self, zone_name: str) -> Dict[str, List[Dict]]:
        records = self.get_records(zone_name)
        a_records = {}
        zone_suffix = '.' + zone_name
        
        for record in records:
            if record.get('type') not in ('A', 'CNAME'):
                continue
            name = record.get('name', '').lower()
            rdata = record.get('rData', {})
            ip = rdata.get('ipAddress') or rdata.get('cname')
            if not ip:
                continue
            
            if name.endswith(zone_suffix):
                short_name = name[:-(len(zone_suffix))]
            elif name == zone_name:
                short_name = '@'
            else:
                continue
            
            a_records.setdefault(short_name, []).append({
                'ip': ip,
                'comments': record.get('comments') or '',
            })
        
        return a_records
    
    def add_record(self, zone_name: str, name: str, ip: str) -> bool:
        params = {
            'zone': zone_name,
            'domain': zone_name if name == '@' else f"{name}.{zone_name}",
            'type': 'A',
            'ttl': 300,
            'ipAddress': ip,
            'comments': MANAGED_COMMENT
        }
        result = self._api_call('/zones/records/add', params)
        
        if result.get('status') == 'ok':
            log.debug(f"Record hinzugefügt: {name}.{zone_name} -> {ip}")
            return True
        
        err = result.get('errorMessage', '')
        if 'already exists' in err:
            log.debug(f"Record existiert bereits: {name}.{zone_name} -> {ip}")
            return True
        
        log.error(f"Konnte Record nicht hinzufügen: {err}")
        return False
    
    def delete_record(self, zone_name: str, name: str, ip: str) -> bool:
        params = {
            'zone': zone_name,
            'domain': zone_name if name == '@' else f"{name}.{zone_name}",
            'type': 'A',
            'ipAddress': ip
        }
        result = self._api_call('/zones/records/delete', params)
        
        if result.get('status') == 'ok':
            log.debug(f"Record gelöscht: {name}.{zone_name}")
            return True
        else:
            log.error(f"Konnte Record nicht löschen: {result}")
            return False
    
    def update_record(self, zone_name: str, name: str, new_ip: str, old_ip: str, comments: str) -> bool:
        params = {
            'zone': zone_name,
            'domain': zone_name if name == '@' else f"{name}.{zone_name}",
            'type': 'A',
            'ipAddress': old_ip,
            'newIpAddress': new_ip,
            'ttl': 300,
            'comments': comments
        }
        result = self._api_call('/zones/records/update', params)
        
        if result.get('status') == 'ok':
            log.debug(f"Record aktualisiert: {name}.{zone_name} -> {new_ip}")
            return True
        
        log.error(f"Konnte Record nicht aktualisieren: {result.get('errorMessage', '')}")
        return False


class DNSSync:
    def __init__(self):
        self.opnsense_url = os.getenv('OPNSENSE_URL', 'https://opnsense.home.arpa')
        self.opnsense_key = os.getenv('OPNSENSE_API_KEY', '')
        self.opnsense_secret = os.getenv('OPNSENSE_API_SECRET', '')
        self.opnsense_verify_ssl = os.getenv('OPNSENSE_VERIFY_SSL', 'false').strip().lower() in ('true', '1', 'yes', 'on')
        self.technitium_url = os.getenv('TECHNITIUM_URL', 'http://technitium.home.arpa:5380')
        self.technitium_token = os.getenv('TECHNITIUM_TOKEN', '')
        self.dns_zone = os.getenv('DNS_ZONE', 'home.arpa').strip().strip('.').lower()
        self.log_level = os.getenv('LOG_LEVEL', 'INFO')
        self.static_entries_str = os.getenv('STATIC_ENTRIES', '')
        self.dashboard_enabled = os.getenv('DASHBOARD_ENABLED', 'true').lower() == 'true'
        self.sync_interval = 5
        self.dashboard_port = 8099
        
        level = logging.getLevelName(self.log_level.upper())
        if not isinstance(level, int):
            log.warning(f"Unbekanntes LOG_LEVEL '{self.log_level}', verwende INFO")
            level = logging.INFO
        logging.getLogger().setLevel(level)
        
        sync_state.opnsense_url = self.opnsense_url
        sync_state.technitium_url = self.technitium_url
        sync_state.dns_zone = self.dns_zone
        sync_state.uptime_start = datetime.now(timezone.utc).isoformat()
        
        self.opnsense = None
        self.technitium = None
        self._stop = threading.Event()
    
    def validate_config(self, discover: bool = False) -> bool:
        if not self.opnsense_url or not self.opnsense_key or not self.opnsense_secret:
            log.error("OPNSENSE_URL, OPNSENSE_API_KEY und OPNSENSE_API_SECRET müssen gesetzt sein")
            return False
        
        if discover:
            return True
        
        if not self.technitium_token:
            log.error("TECHNITIUM_TOKEN muss gesetzt sein")
            return False
        
        self.sync_interval = env_int('SYNC_INTERVAL_MINUTES', '5', 1)
        self.dashboard_port = env_int('DASHBOARD_PORT', '8099', 1, 65535)
        sync_state.sync_interval = self.sync_interval
        return True
    
    def initialize(self):
        self.opnsense = OPNsenseAPI(
            self.opnsense_url,
            self.opnsense_key,
            self.opnsense_secret,
            self.opnsense_verify_ssl
        )
        self.technitium = TechnitiumAPI(
            self.technitium_url,
            self.technitium_token,
            stop=self._stop
        )
    
    def parse_static_entries(self) -> List[DnsEntry]:
        entries = []
        if not self.static_entries_str:
            return entries
        
        for entry in filter(str.strip, self.static_entries_str.split(',')):
            hostname, _, ip = (x.strip().lower() for x in entry.partition('='))
            # typed by the user: *, @ and sub-domain names stay as they are
            hostname = hostname.rstrip('.').removesuffix('.' + self.dns_zone).lstrip('.')
            if not re.fullmatch(r'[a-z0-9_.*@-]+', hostname) or not valid_ipv4(ip):
                log.warning(f"STATIC_ENTRIES: '{entry}' ignoriert, erwartet hostname=ip")
                continue
            entries.append(DnsEntry(hostname, ip, ''))
        
        return entries
    
    def sync(self) -> bool:
        log.info(f"=== Sync Start === Zone: {self.dns_zone}")
        
        try:
            self.opnsense.endpoint_reached = False
            # wpad: a client must not become the web proxy (CERT VU#598349)
            dhcp_entries = [e for e in self.opnsense.get_dhcp_leases() if e.hostname != 'wpad']
            static_mappings = self.opnsense.get_static_mappings()
            manual_entries = self.parse_static_entries()
            
            with sync_state._lock:
                sync_state.dhcp_source = self.opnsense._last_dhcp_source
            
            all_entries = {}
            for entry in dhcp_entries + static_mappings + manual_entries:
                if entry.zone and entry.zone.rstrip('.') != self.dns_zone:
                    log.debug(f"Überspringe {entry.hostname}.{entry.zone} (andere Zone)")
                    continue
                previous = all_entries.get(entry.hostname)
                if previous and previous.ip != entry.ip:
                    log.warning(f"Hostname-Kollision: {entry.hostname} ({previous.ip} / {entry.ip}), verwende {entry.ip}")
                all_entries[entry.hostname] = entry
            
            entries = list(all_entries.values())
            log.info(f"Gesamt: {len(entries)} eindeutige Einträge")
            
            if not self.opnsense.endpoint_reached:
                raise OPNsenseError("Kein OPNsense-API-Endpunkt erreichbar (alle 404), OPNSENSE_URL prüfen")
            
            if not self.technitium.zone_exists(self.dns_zone):
                log.info(f"Zone {self.dns_zone} existiert nicht, erstelle...")
                if not self.technitium.create_zone(self.dns_zone):
                    raise TechnitiumError(f"Zone {self.dns_zone} konnte nicht angelegt werden")
            
            current_records = self.technitium.get_a_records(self.dns_zone)
            log.info(f"Technitium: {len(current_records)} existierende Records")
            
            multi_records = {h for h, recs in current_records.items() if len(recs) > 1}
            for hostname in sorted(multi_records):
                log.warning(f"Mehrere A-Records für {hostname}.{self.dns_zone}, übersprungen")
            current = {h: recs[0] for h, recs in current_records.items() if h not in multi_records}
            
            desired_records = {e.hostname: e.ip for e in entries}
            to_add, to_update, to_delete = [], [], []
            
            for hostname, ip in desired_records.items():
                if hostname in multi_records:
                    continue
                rec = current.get(hostname)
                if rec is None:
                    to_add.append((hostname, ip))
                elif rec['ip'] != ip:
                    if MANAGED_COMMENT not in rec.get('comments', ''):
                        log.warning(f"Record {hostname}.{self.dns_zone} nicht verwaltet, übersprungen")
                        continue
                    to_update.append((hostname, ip, rec))
            
            if not dhcp_entries:
                log.warning("Keine DHCP-Leases gefunden (KEA/Dnsmasq/ISC), überspringe Löschungen")
            else:
                for hostname, rec in current.items():
                    if hostname in desired_records:
                        continue
                    if MANAGED_COMMENT not in rec.get('comments', ''):
                        log.debug(f"Überspringe fremden Record: {hostname}.{self.dns_zone} (kein Managed-Marker)")
                        continue
                    to_delete.append((hostname, rec['ip']))
            
            added = updated = deleted = 0
            
            for hostname, ip in to_add:
                log.info(f"Hinzufügen: {hostname}.{self.dns_zone} -> {ip}")
                if self.technitium.add_record(self.dns_zone, hostname, ip):
                    current[hostname] = {'ip': ip}
                    added += 1
            
            for hostname, new_ip, rec in to_update:
                log.info(f"Aktualisieren: {hostname}.{self.dns_zone} -> {new_ip}")
                if self.technitium.update_record(self.dns_zone, hostname, new_ip, rec['ip'], rec['comments']):
                    current[hostname] = {'ip': new_ip}
                    updated += 1
            
            for hostname, ip in to_delete:
                log.info(f"Löschen: {hostname}.{self.dns_zone} ({ip})")
                if self.technitium.delete_record(self.dns_zone, hostname, ip):
                    deleted += 1
            
            errors = len(to_add) + len(to_update) + len(to_delete) - added - updated - deleted
            synced = [e for e in entries if e.hostname in current and current[e.hostname]['ip'] == e.ip]
            log.info(f"Sync complete: +{added} ~{updated} -{deleted}" + (f" ({errors} Fehler)" if errors else ""))
            
            with sync_state._lock:
                sync_state.last_sync = datetime.now(timezone.utc).isoformat()
                sync_state.last_sync_success = errors == 0
                sync_state.sync_count += 1
                sync_state.error_count += errors
                if errors:
                    sync_state.last_error = f"{errors} Records fehlgeschlagen"
                else:
                    sync_state.last_error = None
                sync_state.records_added = added
                sync_state.records_updated = updated
                sync_state.records_deleted = deleted
                sync_state.total_records = len(synced)
                sync_state.current_entries = sorted(
                    [{'hostname': e.hostname, 'ip': e.ip, 'fqdn': f"{e.hostname}.{self.dns_zone}"} for e in synced],
                    key=lambda x: x['hostname']
                )
            
            return errors == 0
            
        except Exception as e:
            if self._stop.is_set():
                log.info("Sync abgebrochen (Stop angefordert)")
                return False
            if isinstance(e, (OPNsenseError, TechnitiumError)):
                log.error(f"Sync abgebrochen, Abfrage fehlgeschlagen: {e}")
            else:
                log.exception(f"Sync fehlgeschlagen: {e}")
            with sync_state._lock:
                sync_state.last_sync = datetime.now(timezone.utc).isoformat()
                sync_state.last_sync_success = False
                sync_state.error_count += 1
                sync_state.last_error = str(e)
            return False
    
    def run(self, once: bool = False, discover: bool = False):
        try:
            valid = self.validate_config(discover)
        except ValueError as e:
            log.error(str(e))
            valid = False
        if not valid:
            sys.exit(1)
        
        self.initialize()
        
        if discover:
            logging.getLogger().setLevel(logging.INFO)
            self.opnsense.discover_endpoints()
            sys.exit(0)
        
        if once:
            log.info("Einmalige Synchronisation...")
            success = self.sync()
            sys.exit(0 if success else 1)
        
        if self.dashboard_enabled:
            dashboard_thread = threading.Thread(
                target=start_dashboard,
                args=(self.dashboard_port, self.sync_interval),
                daemon=True
            )
            dashboard_thread.start()
            log.info(f"Dashboard gestartet auf Port {self.dashboard_port}")
        
        log.info(f"DNS Sync gestartet - Intervall: {self.sync_interval} Minuten")
        
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: self._stop.set())
        
        while not self._stop.is_set():
            success = self.sync()
            wait = self.sync_interval * 60 if success else 60
            
            next_time = datetime.now(timezone.utc).timestamp() + wait
            with sync_state._lock:
                sync_state.next_sync = datetime.fromtimestamp(next_time, tz=timezone.utc).isoformat()
            
            if success:
                log.info(f"Nächster Sync in {self.sync_interval} Minuten...")
            else:
                log.warning("Sync fehlgeschlagen, retry in 1 Minute...")
            
            self._stop.wait(wait)
        
        log.info("DNS Sync beendet")


# --- Dashboard ---

def create_dashboard_app(sync_interval: int):
    from flask import Flask, jsonify, Response, send_file
    
    app = Flask(__name__)
    
    flask_log = logging.getLogger('werkzeug')
    flask_log.setLevel(logging.WARNING)
    
    DASHBOARD_HTML = get_dashboard_html()
    LOGO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'opnsensetechnitiumdnssync.png')
    
    @app.route('/')
    def index():
        return Response(DASHBOARD_HTML, mimetype='text/html')
    
    @app.route('/logo.png')
    def logo():
        if os.path.isfile(LOGO_PATH):
            return send_file(LOGO_PATH, mimetype='image/png')
        return Response(status=404)
    
    @app.route('/api/status')
    def api_status():
        return jsonify(sync_state.to_dict())
    
    @app.route('/api/logs')
    def api_logs():
        return jsonify(log_buffer.get_logs(limit=100))
    
    @app.route('/health')
    def health():
        with sync_state._lock:
            last_sync = sync_state.last_sync
            success = sync_state.last_sync_success
        if last_sync is None:
            return jsonify({'status': 'ok'})
        if not success:
            return jsonify({'status': 'error', 'reason': 'last sync failed'}), 503
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(last_sync)).total_seconds()
        if age > 3 * sync_interval * 60:
            return jsonify({'status': 'error', 'reason': 'last sync stale'}), 503
        return jsonify({'status': 'ok'})
    
    return app


def start_dashboard(port, sync_interval):
    try:
        app = create_dashboard_app(sync_interval)
        app.run(host='0.0.0.0', port=port, threaded=True)
    except Exception as e:
        log.error(f"Dashboard fehlgeschlagen: {e}")


def get_dashboard_html():
    return '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DNS Sync Dashboard</title>
    <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🔄</text></svg>">
    <style>
        :root {
            color-scheme: dark;
            --bg: #0d1218; --line: #202833; --edge: #5d6978;
            --text: #e9edf2; --soft: #9aa6b5; --link: #69aef2;
            --ok: #5bcb8e; --warn: #efb140; --bad: #ff7b70;
        }
        * { box-sizing: border-box; margin: 0; }
        body {
            display: grid; gap: 1.5rem 4rem; max-width: 80rem; margin: 0 auto; padding: 1.25rem 1rem;
            background: var(--bg); color: var(--text);
            font: 1rem/1.5 system-ui, sans-serif; font-variant-numeric: tabular-nums; overflow-wrap: anywhere;
        }
        body.loading > :not(header), p:empty { display: none; }
        :focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
        h1, h2 { font-size: 1rem; font-weight: 600; }
        #last, label, th, dl, .log, ::placeholder { color: var(--soft); }
        th, dl, .log { font-size: .8125rem; }

        h1 { display: flex; align-items: center; gap: .75rem; margin-bottom: 1rem; color: var(--soft); }
        /* the logo without its margins and word mark */
        h1::before { content: ""; flex: none; width: 2.25rem; height: 2.25rem; background: url(/logo.png) 52.5% 25.7% / 184%; }
        #state { font-size: 2rem; font-weight: 600; line-height: 1.25; }
        p { margin-bottom: .25rem; text-wrap: balance; }
        .ok { color: var(--ok); }
        .warn, .WARNING b { color: var(--warn); }
        .bad, .ERROR b { color: var(--bad); }

        section { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem 1.5rem; }
        section > :last-child { flex: 1 0 100%; }
        label { flex: 1 1 12rem; display: flex; align-items: center; justify-content: end; gap: .5rem; }
        input, select, button { height: 2.75rem; font: inherit; color: inherit; }
        input, select { padding: 0 .75rem; border: 1px solid var(--edge); border-radius: .375rem; background: var(--bg); color: var(--text); }
        input { flex: 1; min-width: 0; appearance: none; }
        table { width: 100%; border-spacing: 0; text-align: left; }
        td { padding: .125rem 0; vertical-align: top; }
        td:first-child { padding-right: 1rem; }
        th { position: sticky; top: 0; padding: 0; background: var(--bg); }
        th:first-child { width: 65%; }
        th button { padding: 0; border: 0; background: none; cursor: pointer; }
        [aria-sort=ascending] button::after { content: " ↑"; }
        [aria-sort=descending] button::after { content: " ↓"; }
        [aria-sort=none] button::after { content: " ↑↓"; }
        th, #records td { border-bottom: 1px solid var(--line); }
        .log { max-height: 70vh; overflow: auto; }
        .log td:first-child, #records td + td { white-space: nowrap; }
        .log td + td { width: 100%; white-space: pre-wrap; }
        .WARNING td + td, .ERROR td + td { color: var(--text); }

        dl { display: grid; grid-template-columns: auto 1fr; align-items: baseline; column-gap: 1.5rem; }
        a { display: inline-block; line-height: 2.75rem; margin-right: 1rem; color: var(--link); }
        a:hover, th button:hover { color: var(--text); }

        @media (min-width: 64rem) {
            body { grid-template-columns: 1fr 1fr; align-items: start; padding: 2rem; }
            dl { grid-area: 1 / 2; }
            section:last-of-type { position: sticky; top: 1rem; }
        }
    </style>
</head>
<body class="loading">
    <header>
        <h1>OPNsense Technitium DNS Sync</h1>
        <p id="state" role="status">Loading</p>
        <p id="reason"></p>
        <p id="next"></p>
        <p id="last"></p>
    </header>

    <section>
        <h2>Synced to <span id="dns_zone"></span>: <span id="count" role="status"></span></h2>
        <label>Filter <input type="search" id="filter" placeholder="Name or address"></label>
        <table>
            <thead><tr>
                <th data-key="hostname" aria-sort="ascending"><button>Host name</button></th>
                <th data-key="ip" aria-sort="none"><button>Address</button></th>
            </tr></thead>
            <tbody id="records"></tbody>
        </table>
    </section>

    <dl>
        <dt>OPNsense</dt><dd id="opnsense_url"></dd>
        <dt>DHCP source</dt><dd id="dhcp_source"></dd>
        <dt>Technitium</dt><dd id="technitium_url"></dd>
        <dt>Syncs</dt><dd id="syncs"></dd>
        <dt>Running since</dt><dd id="since"></dd>
        <dt>Project</dt><dd>
            <a href="https://github.com/RiDDiX/opnsense-technitium-sync">GitHub</a>
            <a href="https://www.paypal.me/RiDDiX93">Buy me a coffee</a>
        </dd>
    </dl>

    <section>
        <h2 id="log-title">Log</h2>
        <label>Level <select id="level">
            <option value="">All</option>
            <option value="ERROR">Errors</option>
            <option value="WARNING">Warnings</option>
            <option value="INFO">Info</option>
            <option value="DEBUG">Debug</option>
        </select></label>
        <div class="log" tabindex="0" role="region" aria-labelledby="log-title">
            <table><tbody id="logs" lang="de"></tbody></table>
        </div>
    </section>

    <script>
        const $ = id => document.getElementById(id);
        const esc = text => Object.assign(document.createElement('span'), { textContent: text }).innerHTML;
        // write only what changed: a selected address stays selected, a screen reader stays quiet
        const put = (id, text) => { if ($(id).textContent !== text) $(id).textContent = text; };
        const fill = (id, html) => { if ($(id).innerHTML !== html) $(id).innerHTML = html; };
        const compare = new Intl.Collator('en', { numeric: true }).compare;
        let state, logs, now;
        let sortKey = 'hostname', descending = false;

        function clock(iso) {
            const date = new Date(iso), today = date.toDateString() === new Date().toDateString();
            return date.toLocaleString([], { timeStyle: 'short', dateStyle: today ? undefined : 'medium' });
        }

        function showState(tone, state, reason = '', next = '', last = '') {
            $('state').className = tone;
            put('state', state);
            put('reason', reason);
            put('next', next);
            put('last', last);
        }

        function renderStatus() {
            const s = state, word = s.last_sync_success ? 'sync' : 'try';
            const next = `Next ${word} ${new Date(s.next_sync) < now ? 'running since' : 'at'} ${clock(s.next_sync)}`;
            const changes = ['added', 'updated', 'deleted'].filter(k => s['records_' + k])
                .map(k => `${s['records_' + k]}\xa0${k}`).join(', ') || 'no changes';
            let last = `Last ${word} at ${clock(s.last_sync)}`;
            if (s.last_sync_success) last += `: ${changes}`;
            else if (s.sync_count) last += `. Last finished sync: ${changes}`;

            if (!s.last_sync) showState('', 'First sync is running');
            else if (!s.last_sync_success) showState('bad', 'Sync failed', s.last_error, next, last);
            else if (!s.total_records) showState('warn', 'No records synced', '', next, last);
            else showState('ok', 'DNS is in sync', '', next, last);

            for (const id of ['dns_zone', 'opnsense_url', 'technitium_url', 'dhcp_source']) put(id, s[id]);
            put('syncs', `every ${s.sync_interval} min, ${s.sync_count} so far, errors: ${s.error_count}`);
            put('since', clock(s.uptime_start));
        }

        function renderRecords() {
            const all = state.current_entries, query = $('filter').value.trim().toLowerCase();
            // the zone counts only with a dot, "home" would match every name in home.arpa
            const name = query.includes('.') ? 'fqdn' : 'hostname';
            const hits = all.filter(e => e[name].includes(query) || e.ip.includes(query));
            hits.sort((a, b) => compare(a[sortKey], b[sortKey]) * (descending ? -1 : 1));
            put('count', hits.length === all.length ? `${all.length}` : `${hits.length} of ${all.length}`);
            const empty = all.length ? 'No match. Records made by hand in Technitium are not listed here.' : 'No records';
            fill('records', hits.map(e => `<tr><td>${esc(e.hostname)}</td><td>${esc(e.ip)}</td></tr>`).join('')
                || `<tr><td colspan="2">${empty}</td></tr>`);
        }

        function renderLogs() {
            const level = $('level').value;
            fill('logs', logs.filter(l => !level || l.level === level).map(l => {
                const label = l.level === 'INFO' ? '' : `<b>${l.level}</b> `;
                return `<tr class="${l.level}"><td>${new Date(l.time).toLocaleTimeString()}</td><td>${label}${esc(l.message)}</td></tr>`;
            }).join('') || '<tr lang="en"><td>No log lines</td></tr>');
        }

        async function refresh() {
            try {
                const signal = AbortSignal.timeout?.(10000);
                const answers = await Promise.all(['/api/status', '/api/logs'].map(url => fetch(url, { signal })));
                if (!answers.every(a => a.ok)) throw new Error(`HTTP ${answers.map(a => a.status)}`);
                [state, logs] = await Promise.all(answers.map(a => a.json()));
                // the clock of the service, the one of this device may be wrong
                now = new Date(answers[0].headers.get('Date'));
                renderStatus();
                renderRecords();
                renderLogs();
                document.body.className = '';
            } catch (err) {
                console.error('Refresh error:', err);
                showState('warn', 'Sync service does not answer', 'Is the container running?',
                    now && `What you see is from ${clock(now)}`);
            }
        }

        document.querySelectorAll('th').forEach((th, i, all) => th.addEventListener('click', () => {
            descending = sortKey === th.dataset.key && !descending;
            sortKey = th.dataset.key;
            all.forEach(other => other.setAttribute('aria-sort', other !== th ? 'none' : descending ? 'descending' : 'ascending'));
            renderRecords();
        }));
        $('filter').addEventListener('input', renderRecords);
        $('level').addEventListener('change', renderLogs);
        document.addEventListener('visibilitychange', () => document.hidden || refresh());
        refresh();
        setInterval(refresh, 15000);
    </script>
</body>
</html>'''


def main():
    parser = argparse.ArgumentParser(description='OPNsense zu TechnitiumDNS Sync')
    parser.add_argument('--once', action='store_true', help='Einmalige Synchronisation')
    parser.add_argument('--discover', action='store_true', help='Teste alle bekannten API-Endpunkte')
    args = parser.parse_args()
    
    sync = DNSSync()
    sync.run(once=args.once, discover=args.discover)


if __name__ == '__main__':
    main()
