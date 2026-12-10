"""Offline regression tests. All responses are mocked, never live measurements."""
import tempfile, unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from TN6_defense_alert import Monitor, config, CHECK, TARGET
from types import SimpleNamespace

def cfg(**changes):
    return config(SimpleNamespace(**({"repeat":3,"timeout":15,"interval":2,"slow":3}|changes)))

def response(status=200, data=None):
    s=MagicMock()
    r=s.return_value.__enter__.return_value.get.return_value.__enter__.return_value
    r.status_code=status
    r.json.return_value=data or {}
    r.iter_content.return_value=iter([b"test"])
    return s

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.m=Monitor(Path(self.tmp.name),cfg())
    def test_allowlist(self):
        with patch("TN6_defense_alert.requests.Session") as s:
            with self.assertRaises(ValueError):
                self.m.request("direct","availability","https://invalid.example/",None,1)
            s.assert_not_called()
        self.assertEqual(self.m.events[-1]["code"],"ALLOWLIST_BLOCK")
    def test_invalid_config(self):
        for options in ({"repeat":6},{"interval":0},{"timeout":31},{"slow":16}):
            with self.assertRaises(ValueError): cfg(**options)
    def test_route_mismatch(self):
        with patch("TN6_defense_alert.requests.Session",response(data={"IsTor":False,"IP":"192.0.2.1"})):
            row=self.m.request("tor","route",CHECK,9150,1)
        self.assertFalse(row["ok"])
        self.assertEqual(self.m.events[-1]["code"],"ROUTE_UNVERIFIED")
    def test_http_failure(self):
        with patch("TN6_defense_alert.requests.Session",response(503)):
            row=self.m.request("direct","availability",TARGET,None,1)
        self.assertFalse(row["ok"])
        self.assertEqual(self.m.events[-1]["code"],"HTTP_FAILURE")
    def test_slow_response(self):
        with patch("TN6_defense_alert.requests.Session",response()), patch("TN6_defense_alert.time.perf_counter",side_effect=[0,4]):
            row=self.m.request("direct","availability",TARGET,None,1)
        self.assertTrue(row["ok"])
        self.assertEqual(self.m.events[-1]["code"],"SLOW_RESPONSE")
    def test_correct_route(self):
        with patch("TN6_defense_alert.requests.Session",response(data={"IsTor":True,"IP":"192.0.2.2"})) as s:
            row=self.m.request("bridge","route",CHECK,9150,1)
        self.assertTrue(row["ok"])
        self.assertFalse(self.m.events)
        sess=s.return_value.__enter__.return_value
        self.assertFalse(sess.trust_env)
        self.assertEqual(sess.proxies["https"],"socks5h://127.0.0.1:9150")
        self.assertFalse(sess.get.call_args.kwargs["allow_redirects"])

if __name__=="__main__":
    unittest.main(verbosity=2)
