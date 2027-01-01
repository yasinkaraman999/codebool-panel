"""Shared non-fixture helpers for the mail-stack tests.

Kept out of ``conftest.py`` so ``pytest tests/mail_server
services/control-api/tests`` cannot resolve a same-named module from the other
test suite's conftest.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / 'ops' / 'mail-server' / 'templates'


class FakeDB:
    """Schema shape used by the render tests; no PostgreSQL required."""

    def __init__(self, tables=None, columns=None, settings=None, domains=None):
        self.offline = None
        self.tables = set(tables if tables is not None else
                          ('mail_domains', 'mailboxes', 'mail_aliases', 'mail_forwarders'))
        self._columns = columns or {
            'mail_domains': {'domain', 'active'},
            'mailboxes': {'local_part', 'domain', 'password_hash', 'quota_mb', 'active'},
            'mail_aliases': {'source', 'destination', 'active'},
            'mail_forwarders': {'source_local', 'domain_id', 'active'},
        }
        self._settings = settings or {}
        self._domains = domains or []
        self._forward_edges = []
        self.updates = []
        self.desired = {}

    def table_exists(self, table):
        return table in self.tables

    def columns(self, table):
        return set(self._columns.get(table, set()))

    def settings(self):
        return dict(self._settings)

    def domains(self):
        return list(self._domains)

    def service_desired(self):
        return dict(self.desired)

    def spam_settings(self):
        return {}

    def forward_graph(self):
        graph = {}
        for source, destination in self._forward_edges:
            graph.setdefault(source, []).append(destination)
        return graph

    def webmail_settings(self):
        return {'enabled': False, 'domains': []}

    def dkim_selectors(self, domain):
        return []

    def mailbox_quotas(self, domain=None):
        return []

    def mailbox_addresses(self):
        return [
            {'domain': item['domain'], 'local_part': item['local_part']}
            for item in getattr(self, 'addresses', [])
        ]

    def service_update(self, service, desired, actual, error=None):
        self.updates.append({'service': service, 'desired': desired,
                             'actual': actual, 'error': error})
        self.desired[service] = {'service': service, 'desired': desired,
                                 'actual': actual, 'last_error': error}
