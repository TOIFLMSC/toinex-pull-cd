from contextlib import contextmanager
from email.utils import formatdate
from io import BytesIO
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

from toinex_cd.github_app import InstallationTokens
from toinex_cd.github_http import GitHubError, GitHubHTTP


ROOT = "/repos/example/project"
PATH = ROOT + "/actions/runs?per_page=100&page=1"
HOST = "productionresultssa123.blob.core.windows.net"
LOCATION = f"https://{HOST}/actions-results/package.zip?sig=private%2Bfixture"


class Reply(BytesIO):
    def __init__(self, status=200, body=b"{}", headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}
        self.reads = []

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, size=-1):
        self.reads.append(size)
        return super().read(size)


class GitHubHTTPTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.waits = []
        self.calls = []
        self.responses = []
        self.tokens = Mock(spec=InstallationTokens)
        self.tokens.token.return_value = "ghs_private_fixture"
        self.client = GitHubHTTP(
            self.tokens, transport=self.transport, clock=lambda: self.now,
            sleep=self.sleep, jitter=lambda: 0.25,
        )
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "package.zip"

    def sleep(self, delay):
        self.waits.append(delay)
        self.now += delay

    @contextmanager
    def transport(self, host, path, headers, timeout):
        self.calls.append((host, path, headers, timeout))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        with response:
            yield response

    def download(self, size=3):
        return self.client.download("example/project", 123, self.path, size)

    def assert_safe_error(self, action):
        with self.assertRaises(GitHubError) as failure:
            action()
        error = failure.exception
        self.assertNotIn("private", str(error))
        self.assertNotIn("example", str(error))
        self.assertIsNone(error.__context__)
        self.assertIsNone(error.__cause__)

    def test_exact_etag_and_detached_cached_data(self):
        weak = 'W/"first"'
        page = PATH[:-1] + "2"
        self.responses.extend([
            Reply(body=b'{"items":[1]}', headers={"ETag": weak}),
            Reply(body=b"[2]", headers={"ETag": '"second"'}),
            Reply(304), Reply(304, headers={"ETag": '"second"'}),
            Reply(body=b'{"items":[3]}'),
            Reply(304),
        ])
        first = self.client.get(PATH)
        first["items"].append(99)
        self.assertEqual(self.client.get(page), [2])
        self.assertEqual(self.client.get(PATH), {"items": [1]})
        self.assertEqual(self.client.get(page), [2])
        self.assertEqual(self.client.get(PATH), {"items": [3]})
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual([c[2].get("If-None-Match") for c in self.calls],
                         [None, None, weak, '"second"', weak, None])
        host, path, headers, timeout = self.calls[0]
        self.assertEqual((host, path, timeout), ("api.github.com", PATH, 15))
        self.assertEqual(headers["Authorization"], "Bearer ghs_private_fixture")
        self.assertEqual(headers["X-GitHub-Api-Version"], "2026-03-10")
        self.assertEqual(headers["Accept"], "application/vnd.github+json")

    def test_fresh_bypasses_cache_and_rejects_304(self):
        self.responses.extend([
            Reply(headers={"ETag": '"first"'}),
            Reply(body=b"[1]", headers={"ETag": '"new"'}),
            Reply(304), Reply(304),
        ])
        self.client.get(PATH)
        self.assertEqual(self.client.get(PATH, fresh=True), [1])
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assert_safe_error(lambda: self.client.get(PATH, fresh=True))
        for _, _, headers, _ in self.calls:
            self.assertNotIn("If-None-Match", headers)

    def test_mismatched_304_invalidates_cache(self):
        self.responses.extend([
            Reply(headers={"ETag": '"first"'}),
            Reply(304, headers={"ETag": '"other"'}),
            Reply(304),
        ])
        self.client.get(PATH)
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertNotIn("If-None-Match", self.calls[-1][2])

    def test_invalid_requests_never_reach_authentication(self):
        for path in (
            "https://api.github.com" + ROOT, "//host" + ROOT, "/users/me",
            "/repos/owner", ROOT + "/../other", ROOT + "/%2e%2e",
            ROOT + "/a%2fb", ROOT + "/foo\\bar", ROOT + "//x",
            ROOT + "/x\r\nHeader: value", ROOT + "#fragment",
            ROOT + "?page=1\n", ROOT + "/x%0A", ROOT + "/%ff",
        ):
            with self.subTest(path=path):
                self.assert_safe_error(lambda: self.client.get(path))
        for repo, ident, size in (
            ("user/repo/extra", 1, 3), ("user/..", 1, 3),
            ("user/repo", True, 3), ("user/repo", 0, 3),
            ("user/repo", 1, True), ("user/repo", 1, 0),
            ("user/repo", 1, 256 * 1024 * 1024 + 1),
        ):
            self.assert_safe_error(lambda: self.client.download(repo, ident, self.path, size))
        self.tokens.token.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_invalid_json_and_status_are_safe(self):
        self.responses.extend([
            Reply(body=b'"private"'), Reply(body=b"private"), Reply(body=b"\xff"),
            Reply(body=b'{"id":1,"id":2}'),
            Reply(body=b"{}" + b" " * (4 * 1024 * 1024)), Reply(302, headers={"Location": LOCATION}),
            Reply(404, b"private"), Reply(403, b"private"), ssl.SSLError("private"),
        ])
        for _ in range(len(self.responses)):
            self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(self.waits, [])
        self.assertFalse(self.responses)

    def test_401_retries_once_without_stale_etag(self):
        self.tokens.token.side_effect = ["old", "old", "new", "new", "another"]
        self.responses.extend([
            Reply(headers={"ETag": '"first"'}), Reply(401), Reply(),
            Reply(401), Reply(401), Reply(),
        ])
        self.client.get(PATH)
        self.assertEqual(self.client.get(PATH), {})
        self.assertEqual(self.calls[2][2]["Authorization"], "Bearer new")
        self.assertNotIn("If-None-Match", self.calls[2][2])
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(self.tokens.invalidate.call_count, 3)
        self.assertEqual(len(self.responses), 1)
        self.assertEqual(self.waits, [])

    def test_bounded_backoff_and_jitter(self):
        self.responses.extend([TimeoutError("private"), Reply(502), Reply(503), Reply()])
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(self.waits, [1.25, 2.25])
        self.assertEqual(len(self.calls), 3)

    def test_retry_after_seconds_date_and_reset(self):
        self.responses.extend([
            Reply(429, headers={"Retry-After": "4"}),
            Reply(503, headers={"Retry-After": formatdate(self.now + 10, usegmt=True)}),
            Reply(),
            Reply(403, headers={"Retry-After": "1", "X-RateLimit-Remaining": "0",
                                "X-RateLimit-Reset": str(self.now + 15)}),
            Reply(),
            Reply(403, b"secondary rate limit"),
            Reply(),
        ])
        for _ in range(3):
            self.assertEqual(self.client.get(PATH), {})
        self.assertEqual(self.waits, [4, 6, 6, 60])

    def test_long_cooldown_and_last_successful_request(self):
        self.responses.extend([
            Reply(429, headers={"Retry-After": "120"}),
            Reply(headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(self.now + 130)}),
            Reply(),
        ])
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assert_safe_error(lambda: self.client.get(ROOT))
        self.now += 120
        self.client.get(ROOT)
        self.assert_safe_error(lambda: self.client.get(PATH, fresh=True))
        self.now += 11
        self.client.get(PATH)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.waits, [])

    def test_storage_failure_cannot_shorten_api_cooldown(self):
        self.responses.extend([
            Reply(302, headers={
                "Location": LOCATION, "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(self.now + 300),
            }),
            Reply(503, headers={"Retry-After": "1"}),
            Reply(),
        ])
        self.assert_safe_error(self.download)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.waits, [])
        self.assertFalse(self.path.exists())
        self.now += 300
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(len(self.calls), 2)
        self.now += 1
        self.assertEqual(self.client.get(PATH), {})

    def test_secondary_limit_increases_cooldown_without_early_retry(self):
        self.responses.extend([Reply(429), Reply(429), Reply()])
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(self.waits, [60])
        self.now += 119
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.now += 1
        self.assertEqual(self.client.get(PATH), {})

    def test_download_follows_one_redirect_without_credentials(self):
        body = b"z" * 140000
        reply = Reply(body=body, headers={"Content-Length": str(len(body))})
        self.responses.extend([Reply(302, headers={"Location": LOCATION}), reply])
        self.assertIsNone(self.download(len(body)))
        self.assertEqual(self.path.read_bytes(), body)
        self.assertEqual(self.calls[0][:2], ("api.github.com", ROOT + "/actions/artifacts/123/zip"))
        self.assertEqual(self.calls[0][2]["Authorization"], "Bearer ghs_private_fixture")
        self.assertEqual(self.calls[1], (HOST, LOCATION.removeprefix("https://" + HOST), {}, 30))
        self.assertEqual(reply.reads, [65536, 65536, len(body) - 131072, 1])
        self.assertTrue(reply.closed)
        self.assert_safe_error(self.download)
        self.assertEqual(self.path.read_bytes(), body)
        self.assertEqual(len(self.calls), 2)

    def test_malformed_retry_after_preserves_valid_reset(self):
        self.responses.extend([
            Reply(302, headers={
                "Location": LOCATION, "Retry-After": "bad",
                "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(self.now + 300),
            }),
            Reply(),
        ])
        self.assert_safe_error(self.download)
        self.assertFalse(self.path.exists())
        self.now += 300
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.waits, [])
        self.now += 1
        self.assertEqual(self.client.get(PATH), {})

    def test_malformed_reset_preserves_valid_retry_after(self):
        self.responses.extend([
            Reply(302, headers={
                "Location": LOCATION, "Retry-After": "300",
                "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "private",
            }),
            Reply(),
        ])
        self.assert_safe_error(self.download)
        self.assertFalse(self.path.exists())
        self.now += 299
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.waits, [])
        self.now += 1
        self.assertEqual(self.client.get(PATH), {})

    def test_malformed_limit_headers_do_not_trigger_wait_or_redirect(self):
        for headers in (
            {"Retry-After": "9" * 5000},
            {"Retry-After": "1, 2"},
            {"Retry-After": "-1"},
            {"Retry-After": "Wed, 01 Jan 2025 00:00:00"},
            {"X-RateLimit-Remaining": "bad", "X-RateLimit-Reset": "bad"},
            {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "9" * 5000},
            {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "bad", "Retry-After": "bad"},
        ):
            with self.subTest(headers=headers):
                self.responses.append(Reply(302, headers={"Location": LOCATION, **headers}))
                self.assert_safe_error(self.download)
                self.assertFalse(self.path.exists())
                self.assertEqual(self.responses, [])
                calls = len(self.calls)
                self.assert_safe_error(lambda: self.client.get(PATH))
                self.assertEqual(len(self.calls), calls)
                self.now += 60
        self.assertEqual(self.waits, [])
        self.assertTrue(all(call[0] == "api.github.com" for call in self.calls))

    def test_malformed_storage_header_cannot_cancel_api_reset(self):
        self.responses.extend([
            Reply(302, headers={
                "Location": LOCATION, "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(self.now + 300),
            }),
            Reply(503, headers={"Retry-After": "bad"}),
            Reply(),
        ])
        self.assert_safe_error(self.download)
        self.assertFalse(self.path.exists())
        self.now += 300
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.waits, [])
        self.now += 1
        self.assertEqual(self.client.get(PATH), {})

    def test_redirect_retry_after_delays_only_the_storage_request(self):
        self.responses.extend([
            Reply(302, headers={"Location": LOCATION, "Retry-After": "10"}),
            Reply(body=b"abc"),
        ])
        self.download()
        self.assertEqual(self.waits, [10])
        self.assertEqual(self.path.read_bytes(), b"abc")
        self.assertEqual(self.calls[1][2], {})

    def test_redirect_retry_after_and_api_reset_have_independent_deadlines(self):
        self.responses.extend([
            Reply(302, headers={
                "Location": LOCATION, "Retry-After": formatdate(self.now + 10, usegmt=True),
                "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(self.now + 300),
            }),
            Reply(body=b"abc"), Reply(),
        ])
        self.download()
        self.assertEqual(self.waits, [10])
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(len(self.calls), 2)
        self.now += 291
        self.assertEqual(self.client.get(PATH), {})

    def test_redirect_retry_after_over_budget_stops_before_storage(self):
        self.responses.extend([
            Reply(302, headers={"Location": LOCATION, "Retry-After": "61"}),
            Reply(body=b"abc"),
        ])
        self.assert_safe_error(self.download)
        self.assertEqual(self.waits, [])
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(self.path.exists())

    def test_redirect_retry_after_shares_wait_budget_with_retries(self):
        self.responses.extend([
            Reply(302, headers={"Location": LOCATION, "Retry-After": "59"}),
            Reply(503),
        ])
        self.assert_safe_error(self.download)
        self.assertEqual(self.waits, [59])
        self.assertEqual(len(self.calls), 2)
        self.assertFalse(self.path.exists())

    def test_reject_untrusted_redirects_before_contacting_storage(self):
        for location in (
            None, "/local", "http://" + HOST + "/file", "https://api.github.com/file",
            "https://private.blob.core.windows.net/file", "https://" + HOST + ".evil.example/file",
            "https://private@" + HOST + "/file", "https://" + HOST + ":443/file",
            LOCATION + "#fragment", LOCATION + "\n", "https://" + HOST + "//other.example/file",
        ):
            with self.subTest(location=location):
                self.responses.append(Reply(302, headers={"Location": location}))
                self.assert_safe_error(self.download)
                self.assertFalse(self.path.exists())
        self.assertTrue(all(host == "api.github.com" for host, *_ in self.calls))

    def test_download_refuses_invalid_body_and_cleans_partial_file(self):
        for reply in (
            Reply(302, headers={"Location": LOCATION}), Reply(401), Reply(206, b"abc"),
            Reply(body=b"ab"), Reply(body=b"abcd"), Reply(body=b"abc", headers={"Content-Length": "2"}),
            Reply(body=b"abc", headers={"Content-Encoding": "gzip"}),
        ):
            self.responses.extend([Reply(302, headers={"Location": LOCATION}), reply])
            self.assert_safe_error(self.download)
            self.assertFalse(self.path.exists())
            self.assertEqual(self.responses, [])
        self.assertEqual(self.waits, [])
        self.tokens.invalidate.assert_not_called()

    def test_temporary_dns_error_retries_but_permanent_dns_error_does_not(self):
        self.responses.extend([
            socket.gaierror(socket.EAI_AGAIN, "private"),
            Reply(),
            socket.gaierror(socket.EAI_NONAME, "private"),
            Reply(),
        ])
        self.assertEqual(self.client.get(PATH), {})
        self.assert_safe_error(lambda: self.client.get(PATH))
        self.assertEqual(self.waits, [1.25])
        self.assertEqual(len(self.calls), 3)

    def test_short_stream_with_matching_content_length_retries_from_api(self):
        self.responses.extend([
            Reply(302, headers={"Location": LOCATION}),
            Reply(body=b"ab", headers={"Content-Length": "3"}),
            Reply(302, headers={"Location": LOCATION + "&new=1"}),
            Reply(body=b"xyz", headers={"Content-Length": "3"}),
        ])
        self.download()
        self.assertEqual(self.path.read_bytes(), b"xyz")
        self.assertEqual(self.waits, [1.25])
        self.assertEqual(self.calls[2][0], "api.github.com")
        self.assertTrue(self.calls[-1][1].endswith("&new=1"))
        self.assertEqual(self.calls[-1][2], {})

    def test_network_failure_after_partial_write_uses_new_redirect(self):
        reply = Reply()
        reply.read = Mock(side_effect=[b"a", TimeoutError("private signed URL")])
        self.responses.extend([
            Reply(302, headers={"Location": LOCATION}), reply,
            Reply(302, headers={"Location": LOCATION + "&new=1"}), Reply(body=b"xyz"),
        ])
        self.download()
        self.assertEqual(self.path.read_bytes(), b"xyz")
        self.assertEqual(self.waits, [1.25])
        self.assertEqual(self.calls[-1][2], {})
        self.assertTrue(self.calls[-1][1].endswith("&new=1"))

    def test_repeated_short_stream_exhausts_budget_and_removes_partial_file(self):
        for _ in range(3):
            self.responses.extend([
                Reply(302, headers={"Location": LOCATION}),
                Reply(body=b"ab", headers={"Content-Length": "3"}),
            ])
        self.assert_safe_error(self.download)
        self.assertEqual(self.waits, [1.25, 2.25])
        self.assertEqual(len(self.calls), 6)
        self.assertFalse(self.path.exists())

    def test_certificate_failure_on_storage_is_terminal(self):
        self.responses.extend([
            Reply(302, headers={"Location": LOCATION}),
            ssl.SSLCertVerificationError("private"),
        ])
        self.assert_safe_error(self.download)
        self.assertEqual(self.waits, [])
        self.assertFalse(self.path.exists())

    @patch("toinex_cd.github_http.HTTPSConnection")
    def test_https_default_does_not_follow_redirects_or_log_headers(self, https):
        connection = https.return_value
        connection.getresponse.return_value.__enter__.return_value = Reply(302)
        client = GitHubHTTP(self.tokens)
        self.assert_safe_error(lambda: client.get(PATH))
        https.assert_called_once_with("api.github.com", timeout=15)
        connection.set_debuglevel.assert_called_once_with(0)
        connection.request.assert_called_once()
        self.assertEqual(connection.request.call_args.args, ("GET", PATH))
        connection.close.assert_called_once()
