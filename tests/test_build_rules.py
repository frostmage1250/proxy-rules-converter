import io
import subprocess
import sys
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from build_rules import (  # noqa: E402
    BuildError,
    collect_git_mappings,
    convert,
    convert_many,
    download,
    fetch_all_sources,
    fetch_git_batch,
    resolve,
    resolve_all,
)


class ConvertTest(unittest.TestCase):
    def test_type_mapping(self):
        rules, skipped = convert(
            "\n".join([
                "# comment", "// comment", "; comment", "",
                "DOMAIN,a.com", "DOMAIN-SUFFIX,b.com", "DOMAIN-KEYWORD,key",
                "DOMAIN-WILDCARD,*.c.com", "DOMAIN-REGEX,^d\\.com$",
                "  IP-CIDR , 1.2.3.0/24 ", "IP-CIDR6,2001:db8::/32", "IP-ASN,13335",
            ]),
            "t",
        )
        self.assertEqual(rules, {
            "domain_set": ["a.com"],
            "domain_suffix_set": ["b.com"],
            "domain_keyword_set": ["key"],
            "domain_wildcard_set": ["*.c.com"],
            "domain_regex_set": ["^d\\.com$"],
            "ip_cidr_set": ["1.2.3.0/24"],
            "ip_cidr6_set": ["2001:db8::/32"],
            "asn_set": ["13335"],
        })
        self.assertEqual(skipped, {})

    def test_regex_keeps_commas(self):
        rules, _ = convert("DOMAIN-REGEX,^a[0-9]{1,3}\\.com$", "t")
        self.assertEqual(rules["domain_regex_set"], ["^a[0-9]{1,3}\\.com$"])

    def test_ipv6_written_as_ip_cidr(self):
        rules, _ = convert("IP-CIDR,1.0.1.0/24\nIP-CIDR,2400:3200::/32", "t")
        self.assertEqual(rules, {"ip_cidr_set": ["1.0.1.0/24"], "ip_cidr6_set": ["2400:3200::/32"]})

    def test_skip_types(self):
        rules, skipped = convert(
            "DOMAIN-SUFFIX,a.com\nDOMAIN-REGEX,^b$\nDOMAIN-KEYWORD,c\nDOMAIN-REGEX,^d$",
            "t", {"DOMAIN-REGEX", "DOMAIN-KEYWORD"},
        )
        self.assertEqual(rules, {"domain_suffix_set": ["a.com"]})
        self.assertEqual(skipped, {"DOMAIN-REGEX": 2, "DOMAIN-KEYWORD": 1})

    def test_process_name_skipped(self):
        rules, skipped = convert("DOMAIN,a.com\nPROCESS-NAME,claude.exe", "t")
        self.assertEqual(rules, {"domain_set": ["a.com"]})
        self.assertEqual(skipped, {"PROCESS-NAME": 1})

    def test_no_resolve_all(self):
        rules, _ = convert(
            "DOMAIN,a.com\nIP-CIDR,1.2.3.0/24,no-resolve\nIP-CIDR6,::1/128,no-resolve\nIP-ASN,1,no-resolve", "t"
        )
        self.assertIs(rules["no_resolve"], True)
        self.assertEqual(list(rules)[-1], "no_resolve")

    def test_no_resolve_none(self):
        rules, _ = convert("IP-CIDR,1.2.3.0/24\nIP-ASN,1", "t")
        self.assertNotIn("no_resolve", rules)

    def test_no_resolve_mixed_fails(self):
        with self.assertRaisesRegex(BuildError, "no-resolve"):
            convert("IP-CIDR,1.2.3.0/24,no-resolve\nIP-CIDR,5.6.7.0/24", "t")

    def test_force_no_resolve(self):
        rules, _ = convert("IP-CIDR,10.0.0.0/8\nIP-CIDR6,fc00::/7", "t", force_no_resolve=True)
        self.assertIs(rules["no_resolve"], True)
        self.assertEqual(list(rules)[-1], "no_resolve")

    def test_unknown_type_fails_with_location(self):
        with self.assertRaisesRegex(BuildError, r"rules\.list:2: .*GEOIP"):
            convert("DOMAIN,a.com\nGEOIP,CN", "rules.list")

    def test_invalid_values_fail(self):
        for line in ("DOMAIN,", "IP-CIDR,not-an-ip", "IP-CIDR6,1.2.3.0/24", "IP-ASN,abc", "DOMAIN,a.com,no-resolve"):
            with self.subTest(line=line), self.assertRaises(BuildError):
                convert(line, "t")

    def test_dedup_keeps_first_order(self):
        rules, _ = convert("DOMAIN,b.com\nDOMAIN,a.com\nDOMAIN,b.com\nDOMAIN-SUFFIX,b.com", "t")
        self.assertEqual(rules, {"domain_set": ["b.com", "a.com"], "domain_suffix_set": ["b.com"]})

    def test_empty_result_fails(self):
        with self.assertRaises(BuildError):
            convert("# only comments\nPROCESS-NAME,a.exe", "t")

    def test_convert_many_merges_and_deduplicates_with_per_source_skip_types(self):
        rules, skipped = convert_many(
            [
                ("DOMAIN,a.com\nDOMAIN,b.com\nDOMAIN-REGEX,^x$", "s1", {"DOMAIN-REGEX"}),
                ("DOMAIN,watermark.example\nDOMAIN,b.com\nDOMAIN,c.com\nDOMAIN-REGEX,^y$", "s2", set(), {"watermark.example"}),
            ],
            "merged.yaml",
        )
        self.assertEqual(rules, {"domain_set": ["a.com", "b.com", "c.com"], "domain_regex_set": ["^y$"]})
        self.assertEqual(skipped, {"DOMAIN-REGEX": 1})


class ResolveTest(unittest.TestCase):
    SOURCES = {
        "bett": {"base": "https://example.com/geo/", "skip_types": ["DOMAIN-REGEX"]},
        "sukka": {"base": "https://ruleset.skk.moe/List/", "exclude": ["watermark.example"]},
    }

    def test_prefix_quotes_path_and_inherits_skip_types(self):
        url, skip, exclude = resolve("bett:geosite/classical/geolocation-!cn.list", self.SOURCES)
        self.assertEqual(url, "https://example.com/geo/geosite/classical/geolocation-%21cn.list")
        self.assertEqual(skip, {"DOMAIN-REGEX"})
        self.assertEqual(exclude, set())
        url, _, _ = resolve("bett:geosite/classical/apple@cn.list", self.SOURCES)
        self.assertTrue(url.endswith("/apple%40cn.list"))

    def test_full_url_and_override(self):
        self.assertEqual(resolve("https://x.org/a.list", self.SOURCES), ("https://x.org/a.list", set(), set()))
        _, skip, _ = resolve({"source": "bett:a.list", "skip_types": []}, self.SOURCES)
        self.assertEqual(skip, set())

    def test_unknown_prefix_fails(self):
        with self.assertRaises(BuildError):
            resolve("nope:a.list", self.SOURCES)

    def test_resolve_all_multi_source(self):
        resolved = resolve_all(
            {"sources": ["bett:a.list", "sukka:non_ip/apple_intelligence.conf"]},
            self.SOURCES,
        )
        self.assertEqual(
            resolved,
            [
                ("https://example.com/geo/a.list", {"DOMAIN-REGEX"}, set()),
                ("https://ruleset.skk.moe/List/non_ip/apple_intelligence.conf", set(), {"watermark.example"}),
            ],
        )

    def test_resolve_all_invalid_multi_source_fails(self):
        for bad in ({"sources": []}, {"source": "bett:a.list", "sources": ["bett:b.list"]}):
            with self.subTest(bad=bad), self.assertRaises(BuildError):
                resolve_all(bad, self.SOURCES)


class DownloadTest(unittest.TestCase):
    @staticmethod
    def _http_error(url, code, reason, retry_after=None):
        headers = Message()
        if retry_after is not None:
            headers["Retry-After"] = retry_after
        return urllib.error.HTTPError(url, code, reason, headers, io.BytesIO(b""))

    @staticmethod
    def _ok_response(body):
        response = mock.MagicMock()
        response.read.return_value = body
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        return response

    def test_retries_503_with_exponential_backoff(self):
        url = "https://raw.githubusercontent.com/example/repo/main/a.list"
        sleeps = []
        side_effect = [
            self._http_error(url, 503, "Backend.max_conn reached"),
            self._http_error(url, 503, "Backend.max_conn reached"),
            self._ok_response(b"DOMAIN,example.com\n"),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=side_effect):
            text = download(url, max_attempts=4, backoff_seconds=2.0, sleep=sleeps.append)
        self.assertEqual(text, "DOMAIN,example.com\n")
        self.assertEqual(sleeps, [2.0, 4.0])

    def test_honors_numeric_retry_after(self):
        url = "https://raw.githubusercontent.com/example/repo/main/a.list"
        sleeps = []
        side_effect = [
            self._http_error(url, 429, "Too Many Requests", retry_after="5"),
            self._ok_response(b"DOMAIN,example.com\n"),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=side_effect):
            text = download(url, max_attempts=3, backoff_seconds=2.0, sleep=sleeps.append)
        self.assertEqual(text, "DOMAIN,example.com\n")
        self.assertEqual(sleeps, [5.0])

    def test_retries_transient_url_error(self):
        url = "https://raw.githubusercontent.com/example/repo/main/a.list"
        sleeps = []
        side_effect = [
            urllib.error.URLError("timed out"),
            self._ok_response(b"DOMAIN,example.com\n"),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=side_effect):
            text = download(url, max_attempts=3, backoff_seconds=1.5, sleep=sleeps.append)
        self.assertEqual(text, "DOMAIN,example.com\n")
        self.assertEqual(sleeps, [1.5])

    def test_does_not_retry_404(self):
        url = "https://raw.githubusercontent.com/example/repo/main/missing.list"
        sleeps = []
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=self._http_error(url, 404, "Not Found"),
        ) as urlopen_mock:
            with self.assertRaisesRegex(BuildError, "HTTP 404 Not Found"):
                download(url, max_attempts=4, backoff_seconds=2.0, sleep=sleeps.append)
        self.assertEqual(urlopen_mock.call_count, 1)
        self.assertEqual(sleeps, [])

    def test_exhausts_retries_on_persistent_503(self):
        url = "https://raw.githubusercontent.com/example/repo/main/a.list"
        sleeps = []
        side_effect = [self._http_error(url, 503, "Backend.max_conn reached") for _ in range(3)]
        with mock.patch("urllib.request.urlopen", side_effect=side_effect) as urlopen_mock:
            with self.assertRaisesRegex(BuildError, "HTTP 503 Backend.max_conn reached"):
                download(url, max_attempts=3, backoff_seconds=2.0, sleep=sleeps.append)
        self.assertEqual(urlopen_mock.call_count, 3)
        self.assertEqual(sleeps, [2.0, 4.0])


class GitBatchFetchTest(unittest.TestCase):
    SOURCES = {
        "bett": {
            "base": "https://raw.githubusercontent.com/org/bett/meta/geo/",
            "repo": "https://github.com/org/bett.git",
            "ref": "meta",
            "root": "geo/",
        },
        "sukka": {
            "base": "https://ruleset.skk.moe/List/",
        },
    }

    def test_fetch_all_sources_batches_git_and_deduplicates(self):
        entries = {
            "a.yaml": "bett:geosite/a.list",
            "b.yaml": {"source": "bett:geosite/a.list", "no_resolve": True},
            "c.yaml": {"sources": ["bett:geosite/c@cn.list", "sukka:x.conf"]},
        }
        resolved_by_file = {k: resolve_all(v, self.SOURCES) for k, v in entries.items()}
        git_mappings = collect_git_mappings(entries, self.SOURCES)

        git_calls = []
        http_calls = []

        def fake_git(repo, ref, rel_paths):
            git_calls.append((repo, ref, list(rel_paths)))
            return {p: f"content:{p}" for p in rel_paths}

        def fake_http(url):
            http_calls.append(url)
            return f"http:{url}"

        contents = fetch_all_sources(
            resolved_by_file,
            git_mappings,
            self.SOURCES,
            use_git=True,
            git_fetcher=fake_git,
            http_fetcher=fake_http,
        )
        self.assertEqual(
            git_calls,
            [("https://github.com/org/bett.git", "meta", ["geo/geosite/a.list", "geo/geosite/c@cn.list"])],
        )
        self.assertEqual(http_calls, ["https://ruleset.skk.moe/List/x.conf"])
        self.assertEqual(contents["https://raw.githubusercontent.com/org/bett/meta/geo/geosite/a.list"], "content:geo/geosite/a.list")
        self.assertEqual(contents["https://raw.githubusercontent.com/org/bett/meta/geo/geosite/c%40cn.list"], "content:geo/geosite/c@cn.list")
        self.assertEqual(contents["https://ruleset.skk.moe/List/x.conf"], "http:https://ruleset.skk.moe/List/x.conf")

    def test_fetch_all_sources_falls_back_to_http_when_git_disabled(self):
        entries = {"a.yaml": "bett:geosite/a.list"}
        resolved_by_file = {k: resolve_all(v, self.SOURCES) for k, v in entries.items()}
        git_mappings = collect_git_mappings(entries, self.SOURCES)
        http_calls = []

        contents = fetch_all_sources(
            resolved_by_file,
            git_mappings,
            self.SOURCES,
            use_git=False,
            http_fetcher=lambda url: (http_calls.append(url) or "ok"),
        )
        self.assertEqual(http_calls, ["https://raw.githubusercontent.com/org/bett/meta/geo/geosite/a.list"])
        self.assertEqual(contents[http_calls[0]], "ok")

    def test_fetch_git_batch_retries_transient_error(self):
        sleeps = []
        attempts = {"count": 0}

        def fake_run(cmd, **kwargs):
            if cmd[1] == "clone":
                attempts["count"] += 1
                if attempts["count"] == 1:
                    raise subprocess.CalledProcessError(128, cmd, stderr="temporary failure")
                return mock.MagicMock(returncode=0)
            if "checkout" in cmd:
                tmp_dir = Path(cmd[2])
                target = tmp_dir / "geo/a.list"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("DOMAIN,a.com\n", encoding="utf-8")
            return mock.MagicMock(returncode=0)

        out = fetch_git_batch(
            "https://github.com/org/bett.git",
            "meta",
            ["geo/a.list"],
            max_attempts=3,
            backoff_seconds=1.5,
            sleep=sleeps.append,
            run=fake_run,
        )
        self.assertEqual(out, {"geo/a.list": "DOMAIN,a.com\n"})
        self.assertEqual(sleeps, [1.5])

    def test_fetch_git_batch_missing_file_fails_without_retry(self):
        sleeps = []
        with self.assertRaisesRegex(BuildError, "Missing file"):
            fetch_git_batch(
                "https://github.com/org/bett.git",
                "meta",
                ["geo/missing.list"],
                max_attempts=3,
                sleep=sleeps.append,
                run=lambda cmd, **kwargs: mock.MagicMock(returncode=0),
            )
        self.assertEqual(sleeps, [])


if __name__ == "__main__":
    unittest.main()
