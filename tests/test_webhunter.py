import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import webhunter as wh


class TestHunt(unittest.TestCase):
    def test_ddg_parser_unwraps_redirect(self):
        fixture = """
        <a rel="nofollow" class="result__a"
           href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fesp32&amp;rut=x">
           Guia ESP32</a>
        <a class="result__snippet" href="#">Tudo sobre ESP32 e automação</a>
        """
        parser = wh._DDGParser()
        parser.feed(fixture)
        self.assertEqual(len(parser.results), 1)
        self.assertEqual(parser.results[0]["url"], "https://example.com/esp32")
        self.assertIn("ESP32", parser.results[0]["title"])

    def test_bing_parser_unwraps_redirect(self):
        import base64
        target = "https://example.com/esp32"
        coded = "a1" + base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
        page = f"""
        <li class="b_algo"><h2><a href="https://www.bing.com/ck/a?u={coded}">
        Guia <strong>ESP32</strong></a></h2>
        <p>Automação com ESP32 passo a passo</p></li>"""
        out = wh.parse_bing(page, 10)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].url, target)
        self.assertIn("ESP32", out[0].title)
        self.assertIn("Automação", out[0].snippet)

    def test_normalize_url_strips_www_utm_and_slash(self):
        a = wh.normalize_url("https://www.Example.com/pagina/?utm_source=x&id=1")
        b = wh.normalize_url("http://example.com/pagina?id=1")
        self.assertEqual(a, b)

    def test_dedupe_and_score_title_wins(self):
        results = [
            wh.Result("Outra coisa", "https://a.com/x", "web", "esp32 no resumo"),
            wh.Result("ESP32 completo", "https://b.com/y", "web", ""),
            wh.Result("ESP32 completo", "https://www.b.com/y/", "web", ""),
        ]
        ranked = wh.score_results("ESP32", wh.dedupe(results))
        self.assertEqual(len(ranked), 2)
        self.assertEqual(ranked[0].url, "https://b.com/y")


class TestDomain(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(wh.normalize_domain("https://www.Exemplo.com.br/pagina"),
                         "exemplo.com.br")
        with self.assertRaises(ValueError):
            wh.normalize_domain("não é domínio")
        with self.assertRaises(ValueError):
            wh.normalize_domain("localhost")

    def test_security_headers_csp_frame_ancestors(self):
        headers = {"Content-Security-Policy": "frame-ancestors 'self'",
                   "Strict-Transport-Security": "max-age=31536000"}
        result = wh.evaluate_security_headers(headers)
        self.assertTrue(result["X-Frame-Options"])
        self.assertTrue(result["Strict-Transport-Security"])
        self.assertFalse(result["X-Content-Type-Options"])


class TestUser(unittest.TestCase):
    def test_username_validation(self):
        with self.assertRaises(ValueError):
            wh.run_user("nome com espaço!")
        with self.assertRaises(ValueError):
            wh.run_user("a")


class TestWatch(unittest.TestCase):
    def test_state_dedupes_per_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = wh.State(str(Path(tmp) / "t.db"))
            self.assertTrue(state.is_new("esp32|a.com/x"))
            self.assertFalse(state.is_new("esp32|a.com/x"))
            self.assertEqual(state.seen_count("esp32"), 1)
            self.assertEqual(state.seen_count("outro"), 0)

    def test_page_change_and_keyword(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = wh.State(str(Path(tmp) / "t.db"))
            self.assertEqual(state.page_change("https://x.com", "h1", False),
                             "baseline")
            self.assertIsNone(state.page_change("https://x.com", "h1", False))
            change = state.page_change("https://x.com", "h2", True)
            self.assertIn("conteúdo mudou", change)
            self.assertIn("APARECEU", change)

    def test_page_digest_ignores_scripts(self):
        a = wh.page_digest("<html><script>var t=1</script><body>Olá mundo</body></html>")
        b = wh.page_digest("<html><script>var t=999</script><body> Olá   mundo </body></html>")
        self.assertEqual(a, b)


class TestFetchSafety(unittest.TestCase):
    def test_blocks_metadata_and_bad_scheme(self):
        with self.assertRaises(wh.FetchError):
            wh.fetch("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(wh.FetchError):
            wh.fetch("file:///etc/passwd")

    def test_private_blocked_but_benchmark_range_allowed(self):
        self.assertIsNotNone(wh._host_is_blocked("192.168.0.1", False))
        self.assertIsNotNone(wh._host_is_blocked("127.0.0.1", False))
        self.assertIsNone(wh._host_is_blocked("192.168.0.1", True))
        # 198.18.0.0/15 aparece em proxy de DNS de alguns ambientes
        self.assertIsNone(wh._host_is_blocked("198.18.223.97", False))


if __name__ == "__main__":
    unittest.main()
