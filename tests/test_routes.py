import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import monitor


class RouteMonitoringTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.paths = patch.multiple(monitor, DOMAINS=root / 'domains.txt', FOUND=root / 'new-ips.tsv',
                                    LOG=root / 'monitor.log', LOCK=root / '.monitor.lock',
                                    ROUTES=root / 'routes.json', create=True)
        self.paths.start()
        self.addCleanup(self.paths.stop)
        monitor.DOMAINS.write_text('example.com\n', encoding='utf-8')

    def run_check(self, interface, addresses=None):
        notifications = []
        with patch.object(monitor, 'dns', return_value=addresses if addresses is not None else ['192.0.2.1']), \
             patch.object(monitor, 'route', return_value=(interface, 'detail')), \
             patch.object(monitor, 'notify', side_effect=lambda title, message: notifications.append((title, message))):
            self.assertEqual(monitor.main(), 0)
        return notifications

    def test_changes_errors_recovery_and_missing_address(self):
        first = self.run_check('amn0')
        self.assertFalse(any('Изменения маршрутов' in title for title, _ in first))
        self.assertEqual(self.run_check('amn0'), [])
        changed = self.run_check('eno1')
        self.assertIn('amn0 → eno1', changed[0][1])
        failed = self.run_check('не определён')
        self.assertIn('ошибка определения маршрута', failed[0][1])
        self.assertEqual(self.run_check('не определён'), [])
        self.assertEqual(self.run_check('unused', addresses=[]), [])
        recovered = self.run_check('amn0')
        self.assertIn('eno1 → amn0', recovered[0][1])
        self.assertEqual(json.loads(monitor.ROUTES.read_text())['example.com']['192.0.2.1'],
                         {'interface': 'amn0', 'error': False})

    def test_first_failure_then_recovery(self):
        self.assertTrue(any('ошибка определения маршрута' in message
                            for _, message in self.run_check('не определён')))
        self.assertTrue(any('маршрут снова определён' in message
                            for _, message in self.run_check('amn0')))

    def test_dns_failure_preserves_route_for_later_comparison(self):
        self.run_check('amn0')
        previous = monitor.ROUTES.read_text()
        with patch.object(monitor, 'dns', side_effect=RuntimeError('DNS failure')), \
             patch.object(monitor, 'route') as route, patch.object(monitor, 'notify'):
            self.assertEqual(monitor.main(), 1)
            route.assert_not_called()
        self.assertEqual(json.loads(monitor.ROUTES.read_text()), json.loads(previous))
        self.assertIn('amn0 → eno1', self.run_check('eno1')[0][1])

    def test_recovery_with_same_interface_is_reported_once(self):
        self.run_check('amn0')
        self.run_check('не определён')
        self.assertIn('маршрут снова определён (amn0)', self.run_check('amn0')[0][1])
        self.assertEqual(self.run_check('amn0'), [])

    def test_invalid_state_is_not_overwritten(self):
        monitor.ROUTES.write_text('{invalid', encoding='utf-8')
        with patch.object(monitor, 'notify'), patch.object(monitor, 'dns') as dns:
            self.assertEqual(monitor.main(), 1)
            dns.assert_not_called()
        self.assertEqual(monitor.ROUTES.read_text(), '{invalid')

    def test_failed_replace_preserves_previous_state(self):
        self.run_check('amn0')
        previous = monitor.ROUTES.read_text()
        with patch.object(monitor.os, 'replace', side_effect=OSError('failure')):
            with patch.object(monitor, 'dns', return_value=['192.0.2.1']), \
                 patch.object(monitor, 'route', return_value=('eno1', 'detail')), \
                 patch.object(monitor, 'notify'):
                self.assertEqual(monitor.main(), 1)
        self.assertEqual(monitor.ROUTES.read_text(), previous)
        self.assertEqual(list(monitor.ROUTES.parent.glob('.routes-*')), [])

    def test_new_ip_is_reported_if_saving_routes_fails(self):
        notifications = []
        with patch.object(monitor, 'dns', return_value=['192.0.2.1']), \
             patch.object(monitor, 'route', return_value=('amn0', 'detail')), \
             patch.object(monitor, 'notify', side_effect=lambda title, message: notifications.append(title)), \
             patch.object(monitor.os, 'replace', side_effect=OSError('failure')):
            self.assertEqual(monitor.main(), 1)
        self.assertIn('Новые IP: 1', notifications)
        self.assertIn('Ошибка мониторинга DNS', notifications)


if __name__ == '__main__':
    unittest.main()
