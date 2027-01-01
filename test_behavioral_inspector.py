import unittest
from behavioral_inspector import analyze, MAX_EVENTS

class BehavioralTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(analyze([])["event_counts"], {})
    def test_connection(self):
        result = analyze([{"kind":"connect","ip":"8.8.8.8","port":443}])
        self.assertEqual(result["connection_scope"], {"global":1})
    def test_private(self):
        self.assertEqual(analyze([{"kind":"connect","ip":"127.0.0.1","port":80}])["connection_scope"], {"non_global":1})
    def test_redaction(self):
        result = analyze([{"kind":"file_access","resource":"contacts","path":"SECRET"}])
        self.assertNotIn("SECRET", str(result))
        self.assertEqual(result["resource_counts"], {"contacts":1})
    def test_invalid(self):
        for event in [None, {}, {"kind":[]}, {"kind":"connect","ip":"bad","port":443}, {"kind":"connect","ip":"::1","port":True}]:
            with self.subTest(event=event), self.assertRaises(ValueError):
                analyze([event])
    def test_limit(self):
        with self.assertRaises(ValueError):
            analyze([{}]*(MAX_EVENTS+1))
    def test_process_dns(self):
        self.assertEqual(analyze([{"kind":"dns"},{"kind":"process_start"}])["event_counts"], {"dns":1,"process_start":1})

if __name__ == "__main__":
    unittest.main()
