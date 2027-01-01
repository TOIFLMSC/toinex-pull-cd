"""Integration checks use a fresh key and synthetic application data only."""

import json
from pathlib import Path
import tempfile
import unittest

from toinex_cd import bundle
from toinex_cd.github_app import RS256Signer
from toinex_cd.profile import Profile


ROOT = Path(__file__).resolve().parents[1]


class IntegrationTests(unittest.TestCase):
    def test_synthetic_signer(self):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError:
            self.skipTest("requires cryptography")
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        signer = RS256Signer(lambda: pem)
        data = b"synthetic-header.synthetic-claims"
        private.public_key().verify(signer(data), data, padding.PKCS1v15(), hashes.SHA256())

    def test_json_contracts(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("requires jsonschema")
        path = ROOT / "examples/profile.json"
        profile = Profile.load(path)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "app.py").write_bytes(b"pass")
            bundle.build(source, profile.manifest("a"*40, 123, 1))
            for name, document in (("profile", path), ("manifest", source / "manifest.json")):
                schema = ROOT / "schemas" / (name + ".schema.json")
                jsonschema.validate(json.loads(document.read_bytes()), json.loads(schema.read_bytes()))
