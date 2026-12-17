from __future__ import annotations

import base64
import sys
import types

# The Kotlin service must reject this empty chain before the Python positive-path
# reference parser is needed. Stub only that unused positive-path dependency.
reference = types.ModuleType("trustmesh.attestation_reference")
class AttestationStructureError(ValueError):
    pass
reference.AttestationStructureError = AttestationStructureError
reference.cross_check_verified_attestation = lambda *_args: (_ for _ in ()).throw(
    AssertionError("positive reference parser must not run for a Kotlin rejection")
)
sys.modules.setdefault("trustmesh.attestation_reference", reference)

from trustmesh.attestation import verify_android_attestation


def test_real_python_client_calls_live_kotlin_verify_http_service():
    verdict = verify_android_attestation(
        certificate_chain_base64=[],
        expected_challenge=b"t" * 32,
        public_key_x509_base64=base64.b64encode(b"not-a-key").decode("ascii"),
    )
    assert verdict.verified is False
    assert verdict.reason == "CERTIFICATE_CHAIN_LENGTH_INVALID"
