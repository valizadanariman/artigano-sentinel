import sys
import types
import unittest
import urllib.request
from unittest.mock import patch

from sentinel.engine import Store
from sentinel.rules import BUILTINS
from sentinel.server import make_server, run_desktop


class DesktopWindowTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(':memory:', BUILTINS)
        self.server, _ = make_server(self.store)
        self.url = f'http://127.0.0.1:{self.server.server_port}/'

    def tearDown(self):
        self.server.server_close()
        self.store.db.close()

    def test_desktop_window_serves_ui_and_stops_server_on_close(self):
        opened = {}

        def create_window(title, url, **options):
            opened.update(title=title, url=url, options=options)

        def start():
            with urllib.request.urlopen(opened['url'], timeout=5) as response:
                opened['page'] = response.read()

        fake_webview = types.SimpleNamespace(create_window=create_window, start=start)
        with patch.dict(sys.modules, {'webview': fake_webview}):
            run_desktop(self.server, self.url)

        self.assertEqual(opened['title'], 'Artigano Sentinel')
        self.assertEqual(opened['url'], self.url)
        self.assertEqual(opened['options']['min_size'], (720, 560))
        self.assertIn(b'Artigano Sentinel', opened['page'])
        with self.assertRaises(OSError):
            urllib.request.urlopen(self.url, timeout=1)

    def test_desktop_window_error_still_stops_server(self):
        def fail_to_start():
            raise RuntimeError('Native window unavailable')

        fake_webview = types.SimpleNamespace(create_window=lambda *args, **kwargs: None, start=fail_to_start)
        with patch.dict(sys.modules, {'webview': fake_webview}):
            with self.assertRaisesRegex(RuntimeError, 'Native window unavailable'):
                run_desktop(self.server, self.url)

        with self.assertRaises(OSError):
            urllib.request.urlopen(self.url, timeout=1)


if __name__ == '__main__':
    unittest.main()
