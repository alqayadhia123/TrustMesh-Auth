from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urlsplit


@dataclass(frozen=True)
class AttestationVerdict:
    verified: bool
    reason: str
    security_level: str | None = None
    verified_boot_state: str | None = None
    device_locked: bool | None = None
    application_id_verified: bool = False
    key_origin_generated: bool = False
    user_authentication_required: bool = False
    public_key_matches: bool = False
    reference_cross_check_passed: bool = False
    attestation_version: int | None = None
    attested_package_names: tuple[str, ...] = ()


class AttestationVerifierUnavailable(RuntimeError):
    pass


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


def verify_android_attestation(
    certificate_chain_base64: list[str],
    expected_challenge: bytes,
    public_key_x509_base64: str,
) -> AttestationVerdict:
    """Production Python-to-Kotlin loopback client; never trusts client hints."""
    endpoint = os.getenv("TRUSTMESH_ATTESTATION_VERIFIER_URL", "http://127.0.0.1:8765/verify")
    parsed = urlsplit(endpoint)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise AttestationVerifierUnavailable("attestation_verifier_must_be_loopback_http")
    payload = json.dumps({
        "certificate_chain_base64": certificate_chain_base64,
        "expected_challenge_base64": base64.b64encode(expected_challenge).decode("ascii"),
        "public_key_x509_base64": public_key_x509_base64,
    }).encode("utf-8")
    request = Request(endpoint, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with build_opener(_NoRedirectHandler).open(request, timeout=8) as response:
            if response.status != 200:
                raise AttestationVerifierUnavailable(f"verifier_http_{response.status}")
            raw = json.loads(response.read(16_384).decode("utf-8"))
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise AttestationVerifierUnavailable("android_attestation_verifier_unavailable") from exc
    if not isinstance(raw, dict):
        raise AttestationVerifierUnavailable("attestation_verifier_invalid_response")

    verified = raw.get("verified") is True
    reason = str(raw.get("reason", "attestation_verifier_invalid_response"))[:160]
    if not verified:
        return AttestationVerdict(
            verified=False,
            reason=reason,
            security_level=raw.get("security_level"),
            verified_boot_state=raw.get("verified_boot_state"),
            device_locked=raw.get("device_locked"),
            application_id_verified=raw.get("application_id_verified") is True,
            key_origin_generated=raw.get("key_origin_generated") is True,
            user_authentication_required=raw.get("user_authentication_required") is True,
            public_key_matches=raw.get("public_key_matches") is True,
        )

    # Positive-verdict defense-in-depth uses the full backend reference parser.
    from .attestation_reference import AttestationStructureError, cross_check_verified_attestation

    try:
        chain = [base64.b64decode(item, validate=True) for item in certificate_chain_base64]
        public_key = base64.b64decode(public_key_x509_base64, validate=True)
        check = cross_check_verified_attestation(chain, expected_challenge, public_key, str(raw.get("security_level")))
        if not (
            check.challenge_matches and check.public_key_matches
            and raw.get("application_id_verified") is True
            and raw.get("key_origin_generated") is True
            and raw.get("user_authentication_required") is True
            and raw.get("public_key_matches") is True
            and raw.get("device_locked") is True
            and raw.get("verified_boot_state") == "VERIFIED"
        ):
            raise AttestationStructureError("official and independent attestation checks disagree")
    except (ValueError, AttestationStructureError) as exc:
        return AttestationVerdict(False, f"ATTESTATION_REFERENCE_CROSS_CHECK_FAILED:{str(exc)[:96]}")
    return AttestationVerdict(
        True, reason, raw.get("security_level"), raw.get("verified_boot_state"),
        raw.get("device_locked"), True, True, True, True, True,
        check.attestation_version, check.package_names,
    )
