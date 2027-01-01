import unittest
from behavioral_inspector import analyze, MAX_EVENTS, render_html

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

    def test_telemetry_hint(self):
        result = analyze([{"kind":"dns","domain":"Telemetry.example."},{"kind":"dns","domain":"nottelemetry.example"}])
        self.assertEqual(result["telemetry_hints"], {"dns_label_hint":1})
        self.assertNotIn("example", str(result))
    def test_dns_invalid(self):
        for domain in ["a..b", "-a.example", "<script>", "a"*64+".example"]:
            with self.assertRaises(ValueError):
                analyze([{"kind":"dns","domain":domain}])
    def test_ports(self):
        self.assertEqual(analyze([{"kind":"connect","ip":"::1","port":443}])["destination_ports"], {"443":1})
    def test_background(self):
        result = analyze([{"kind":"process_start","background":True},{"kind":"process_start","background":False},{"kind":"process_start"}])
        self.assertEqual(result["process_activity"], {"background":1,"foreground":1,"unknown":1})
    def test_invalid_background(self):
        with self.assertRaises(ValueError):
            analyze([{"kind":"process_start","background":1}])
    def test_html_escape(self):
        self.assertNotIn("<script>", render_html({"value":"<script>"}))
        self.assertIn("&lt;script&gt;", render_html({"value":"<script>"}))

if __name__ == "__main__":
    unittest.main()
