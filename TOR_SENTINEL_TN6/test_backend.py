import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
from contextlib import contextmanager
import backend as b

def mock_response(data=None,status=200):
    s=MagicMock()
    r=s.return_value.__enter__.return_value.get.return_value.__enter__.return_value
    r.status_code=status
    r.iter_content.return_value=[json.dumps(data or {}).encode()]
    return s

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=b.HOME/".tmp");self.addCleanup(self.tmp.cleanup)
        self.r=b.Run(b.Config(1,3,1,2),base=Path(self.tmp.name))
    def test_config(self):
        for kwargs in ({"repeat":6},{"interval":0},{"timeout":31},{"slow":20}):
            with self.assertRaises(ValueError):b.Config(**kwargs)
    def test_allowlist_no_network(self):
        with patch("backend.new_session") as s:
            with self.assertRaises(ValueError):self.r.request("direct",None,"https://not-allowed.example/","resource",1)
            s.assert_not_called()
        self.assertEqual(self.r.events[-1]["code"],"ALLOWLIST_BLOCK")
    def test_session(self):
        with b.new_session(9150,"tor") as s:
            self.assertFalse(s.trust_env);self.assertEqual(s.proxies["https"],"socks5h://127.0.0.1:9150")
        with self.assertRaises(ValueError):b.new_session(None,"tor")
        with b.new_session(None,"direct") as s:self.assertFalse(s.trust_env);self.assertEqual(s.proxies,{})
    def test_false_istor_stops(self):
        @contextmanager
        def fake(*args):yield 9150,{"verified":True,"use_bridges":False}
        m=mock_response({"IsTor":False,"IP":"192.0.2.1"})
        with patch("backend.isolated",fake),patch("backend.new_session",m):
            # Context manager mock must pass proxy preflight.
            s=m.return_value.__enter__.return_value
            s.trust_env=False;s.proxies={"https":"socks5h://127.0.0.1:9150"}
            self.r.mode("tor")
        self.assertFalse(self.r.states["tor"]["verified"])
        self.assertEqual(len(self.r.rows),1)
        self.assertFalse(self.r.rows[0]["ok"])
        self.assertEqual(s.get.call_count,1)
    def test_request_options(self):
        m=mock_response({"IsTor":True,"IP":"192.0.2.1"})
        with patch("backend.new_session",m):
            row=self.r.request("bridge",9150,b.CHECK,"route",1)
        self.assertTrue(row["ok"])
        s=m.return_value.__enter__.return_value
        self.assertFalse(s.get.call_args.kwargs["allow_redirects"])
        self.assertTrue(s.get.call_args.kwargs["stream"])
    def test_slow(self):
        self.assertTrue(self.r.slow_rule("controlled",3,"synthetic"))
        self.assertEqual(self.r.events[0]["source"],"synthetic")
        self.assertFalse(self.r.slow_rule("direct",1))
    def test_faults_integrity(self):
        self.r.faults();dest=self.r.finalize(compare=False)
        results={t["tc"]:t["status"] for t in self.r.tests}
        self.assertEqual(results,dict(TC09="PASS",TC10="PASS",TC11="PASS",TC12="PASS"))
        self.assertTrue(all(b.verify_manifest(dest).values()))
        (dest/"samples.csv").write_text("changed")
        with self.assertRaises(ValueError):b.verify_manifest(dest)
if __name__=="__main__":unittest.main(verbosity=2)
