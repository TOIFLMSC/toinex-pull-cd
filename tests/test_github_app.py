import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import sys
import unittest
from unittest.mock import Mock, patch

from toinex_cd.github_app import InstallationTokenError, InstallationTokens, RS256Signer


NOW = 1_800_000_000
PERMISSIONS = {"metadata": "read", "contents": "read", "actions": "read"}


def response(**changes):
    data = {
        "token": "ghs_fixture_credential",
        "expires_at": datetime.fromtimestamp(NOW + 3600, timezone.utc).isoformat(),
        "permissions": PERMISSIONS,
        "repository_selection": "selected",
        "repositories": [{"id": 123}],
    }
    return 201, json.dumps(data | changes).encode()


class InstallationTokenTests(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.signer = Mock(return_value=b"\xfb\xff")
        self.transport = Mock(return_value=response())

    def tokens(self, **options):
        return InstallationTokens(
            "Iv1.example", 456, 123, self.signer,
            clock=lambda: self.now, transport=self.transport, **options,
        )

    def assert_unavailable(self, tokens):
        with self.assertRaises(InstallationTokenError) as failure:
            tokens.token()
        error = failure.exception
        self.assertEqual(str(error), "GitHub App installation token unavailable")
        self.assertIsNone(error.__context__)
        self.assertIsNone(error.__cause__)

    def test_jwt_and_minimal_request(self):
        self.assertEqual(self.tokens().token(), "ghs_fixture_credential")
        path, headers, body = self.transport.call_args.args
        self.assertEqual(path, "/app/installations/456/access_tokens")
        self.assertEqual(json.loads(body), {"repository_ids": [123], "permissions": PERMISSIONS})
        self.assertEqual(headers["X-GitHub-Api-Version"], "2026-03-10")
        self.assertEqual(headers["Accept"], "application/vnd.github+json")
        self.assertEqual(headers["Content-Type"], "application/json")
        scheme, jwt = headers["Authorization"].split()
        self.assertEqual(scheme, "Bearer")
        header, claims, signature = jwt.split(".")
        self.assertNotIn("=", jwt)
        self.assertEqual(json.loads(base64.urlsafe_b64decode(header + "==")), {
            "alg": "RS256", "typ": "JWT",
        })
        self.assertEqual(json.loads(base64.urlsafe_b64decode(claims + "==")), {
            "iss": "Iv1.example", "iat": NOW - 60, "exp": NOW + 540,
        })
        self.signer.assert_called_once_with(f"{header}.{claims}".encode())
        self.assertEqual(signature, "-_8")

    def test_pr_permission_and_variable_length_token(self):
        permissions = PERMISSIONS | {"pull_requests": "read"}
        credential = "ghs_123_" + "a" * 200 + ".payload.signature"
        self.transport.return_value = response(permissions=permissions, token=credential)
        self.assertEqual(self.tokens(pull_requests=True).token(), credential)
        self.assertEqual(json.loads(self.transport.call_args.args[2])["permissions"], permissions)
        self.assert_unavailable(self.tokens())

    def test_reject_invalid_configuration_before_signing(self):
        for invalid in (True, 0, -1, "123", 123.0, None):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    InstallationTokens("app", invalid, 123, self.signer)
                with self.assertRaises(ValueError):
                    InstallationTokens("app", 456, invalid, self.signer)
        with self.assertRaises(ValueError):
            InstallationTokens("app\n", 456, 123, self.signer)
        with self.assertRaises(ValueError):
            self.tokens(pull_requests="false")
        self.signer.assert_not_called()

    def test_refresh_and_rotation(self):
        tokens = self.tokens()
        self.assertEqual(tokens.token(), "ghs_fixture_credential")
        self.now += 3299
        self.assertEqual(tokens.token(), "ghs_fixture_credential")
        self.transport.assert_called_once()
        self.now += 1
        self.transport.return_value = response(token="ghs_fresh", expires_at="2028-01-01T00:00:00Z")
        self.assertEqual(tokens.token(), "ghs_fresh")
        tokens.invalidate()
        self.transport.return_value = response(token="ghs_rotated", expires_at="2028-01-01T00:00:00Z")
        self.assertEqual(tokens.token(), "ghs_rotated")
        self.assertEqual(self.signer.call_count, 3)

    def test_short_lifetime_and_clock_rollback_trigger_refresh(self):
        expires = datetime.fromtimestamp(NOW + 600, timezone.utc).isoformat()
        self.transport.return_value = response(expires_at=expires)
        tokens = self.tokens()
        tokens.token()
        self.now += 299
        tokens.token()
        self.transport.assert_called_once()
        self.now += 1
        self.transport.return_value = response(token="ghs_fresh")
        self.assertEqual(tokens.token(), "ghs_fresh")
        self.now = NOW
        self.transport.return_value = response(token="ghs_after_rollback")
        self.assertEqual(tokens.token(), "ghs_after_rollback")

    def test_expiry_during_exchange_and_failed_refresh(self):
        tokens = self.tokens()
        tokens.token()
        self.now += 3300
        self.transport.return_value = (401, b"secret")
        self.assert_unavailable(tokens)
        self.now = NOW
        self.assert_unavailable(tokens)
        self.assertEqual(self.transport.call_count, 3)

        def delayed(*args):
            self.now += 3300
            return response()

        self.transport.side_effect = delayed
        self.assert_unavailable(tokens)

    def test_concurrent_callers_share_one_exchange(self):
        tokens = self.tokens()
        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(lambda _: tokens.token(), range(32)))
        self.assertEqual(results, ["ghs_fixture_credential"] * 32)
        self.transport.assert_called_once()

    def test_reject_unexpected_scope_and_invalid_credentials(self):
        for changes in (
            {"repository_selection": "all"},
            {"repositories": []},
            {"repositories": [{"id": 123}, {"id": 456}]},
            {"repositories": [{"id": 456}]},
            {"repositories": [{"id": 123.0}]},
            {"permissions": PERMISSIONS | {"contents": "write"}},
            {"permissions": {"contents": "read"}},
            {"permissions": PERMISSIONS | {"issues": "read"}},
            {"token": "ghs_secret\r\nInjected: value"},
            {"token": ""},
            {"expires_at": "2027-01-01T00:00:00Z"},
            {"expires_at": "2028-01-01T00:00:00"},
        ):
            with self.subTest(changes=changes):
                self.transport.return_value = response(**changes)
                self.assert_unavailable(self.tokens())

    def test_no_secret_in_errors_or_exception_chain(self):
        tokens = self.tokens()
        self.signer.side_effect = ValueError("private key fixture")
        self.assert_unavailable(tokens)
        self.transport.assert_not_called()
        self.signer.side_effect = None
        self.transport.side_effect = OSError("Bearer secret")
        self.assert_unavailable(tokens)
        self.transport.side_effect = None
        for reply in (
            (403, b"secret"), (302, response()[1]),
            (201, b'{"token":"secret"'), (201, b"{}"),
            (201, b'{"token":"secret",' + response()[1][1:]),
            (201, response()[1] + b" " * 262144),
        ):
            self.transport.return_value = reply
            self.assert_unavailable(tokens)

    @patch("toinex_cd.github_app.HTTPSConnection")
    def test_default_transport_reads_bounded_response_and_closes_connection(self, https):
        connection = https.return_value
        reply = connection.getresponse.return_value.__enter__.return_value
        reply.status, reply.read.return_value = response()
        tokens = InstallationTokens("app", 456, 123, self.signer, clock=lambda: NOW)
        self.assertEqual(tokens.token(), "ghs_fixture_credential")
        reply.read.assert_called_once_with(256 * 1024 + 1)
        connection.close.assert_called_once()
        tokens.invalidate()
        reply.read.side_effect = TimeoutError("secret")
        self.assert_unavailable(tokens)
        self.assertEqual(connection.close.call_count, 2)

    @patch("toinex_cd.github_app.HTTPSConnection")
    def test_default_transport_never_follows_redirect(self, https):
        connection = https.return_value
        reply = connection.getresponse.return_value.__enter__.return_value
        reply.status = 307
        reply.getheader.return_value = "https://other.example/"
        tokens = InstallationTokens("app", 456, 123, self.signer, clock=lambda: NOW)
        self.assert_unavailable(tokens)
        https.assert_called_once_with("api.github.com", timeout=15)
        connection.set_debuglevel.assert_called_once_with(0)
        connection.request.assert_called_once()
        self.assertEqual(connection.request.call_args.args[:2], (
            "POST", "/app/installations/456/access_tokens",
        ))
        reply.read.assert_not_called()
        connection.close.assert_called_once()

    def test_signer_uses_rsa_pkcs1_v15_sha256_and_reloads_pem(self):
        primitives = Mock()
        asymmetric = Mock()
        asymmetric.rsa.RSAPrivateKey = type("RSAPrivateKey", (), {"sign": None})
        key = Mock(spec=asymmetric.rsa.RSAPrivateKey)
        key.key_size = 2048
        key.sign.return_value = b"signature"
        primitives.serialization.load_pem_private_key.return_value = key
        load_pem = Mock(side_effect=[b"first", b"second"])
        signer = RS256Signer(load_pem)
        with patch.dict(sys.modules, {
            "cryptography.hazmat.primitives": primitives,
            "cryptography.hazmat.primitives.asymmetric": asymmetric,
        }):
            self.assertEqual(signer(b"message"), b"signature")
            key.sign.assert_called_once_with(
                b"message", asymmetric.padding.PKCS1v15.return_value,
                primitives.hashes.SHA256.return_value,
            )
            asymmetric.padding.PKCS1v15.assert_called_once_with()
            primitives.hashes.SHA256.assert_called_once_with()
            primitives.serialization.load_pem_private_key.assert_called_once_with(
                b"first", password=None,
            )
            key.key_size = 1024
            with self.assertRaises(ValueError):
                signer(b"message")
            primitives.serialization.load_pem_private_key.assert_called_with(
                b"second", password=None,
            )
