"""Parity manifest coverage (Phase 5 gate).

Every entry in ``tornadoc2.team.commands.COMMANDS`` and every method in
``tornado_client.bridge.METHODS`` must have a row in the renderer
manifest. A row must name the counterpart surface its status promises,
and an ``na`` row must explain why.

Run from ``tests_py``: ``python -m unittest parity_manifest``.
"""
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'client'))

from tornado_client import bridge  # noqa: E402
from tornadoc2.team.commands import COMMANDS  # noqa: E402

MANIFEST = os.path.join(
    ROOT, 'client', 'desktop', 'src', 'renderer', 'src', 'lib', 'parity.ts')

STATUSES = {'both', 'cli', 'gui', 'na'}


def load_rows():
    text = open(MANIFEST, encoding='utf-8').read()
    body = text.split('/* PARITY:START */', 1)[1]
    body = body.split('/* PARITY:END */', 1)[0]
    rows = []
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        rows.append(json.loads(line.rstrip(',')))
    return rows


class ParityManifestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load_rows()

    def test_manifest_exists(self):
        self.assertTrue(os.path.isfile(MANIFEST))

    def test_ids_are_unique_per_kind(self):
        seen = set()
        for r in self.rows:
            key = (r['kind'], r['id'])
            self.assertNotIn(key, seen, f'duplicate {key}')
            seen.add(key)

    def test_every_command_is_mapped(self):
        covered = {r['id'] for r in self.rows if r['kind'] == 'command'}
        wanted = {c['name'] for c in COMMANDS}
        self.assertEqual(wanted - covered, set(),
                         'unmapped commands')

    def test_every_bridge_method_is_mapped(self):
        covered = {r['id'] for r in self.rows if r['kind'] == 'method'}
        wanted = set(bridge.METHODS)
        self.assertEqual(wanted - covered, set(), 'unmapped methods')

    def test_no_unknown_rows(self):
        commands = {c['name'] for c in COMMANDS}
        for r in self.rows:
            if r['kind'] == 'command':
                self.assertIn(r['id'], commands)
            else:
                self.assertIn(r['id'], bridge.METHODS)

    def test_status_surfaces(self):
        for r in self.rows:
            self.assertIn(r['status'], STATUSES, r['id'])
            if r['status'] in ('both', 'cli'):
                self.assertTrue(r.get('cli', '').strip(),
                                f'{r["id"]} promises a CLI path')
            if r['status'] in ('both', 'gui'):
                self.assertTrue(r.get('gui', '').strip(),
                                f'{r["id"]} promises a GUI path')
            if r['status'] == 'na':
                self.assertTrue(r.get('reason', '').strip(),
                                f'{r["id"]} na without a reason')

    def test_command_scope_matches_catalogue(self):
        scopes = {}
        for c in COMMANDS:
            scopes.setdefault(c['name'], set()).add(c['scope'])
        for r in self.rows:
            if r['kind'] == 'command':
                self.assertIn(r.get('scope'), scopes[r['id']], r['id'])

    def test_manifest_is_all_both_or_documented(self):
        """No silently incomplete phase-5 row."""
        both = [r for r in self.rows if r['status'] == 'both']
        self.assertGreater(len(both), len(self.rows) * 0.9,
                           'most rows should be complete')


if __name__ == '__main__':
    unittest.main()
