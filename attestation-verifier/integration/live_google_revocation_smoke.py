#!/usr/bin/env python3
"""Live Google Android Key Attestation status endpoint network smoke test.

Checks DNS resolution, TLS hostname validation, a deliberately tiny client timeout,
and a subsequent normal request to prove recovery. No credentials or secrets.
"""
from __future__ import annotations

import json
import socket
import ssl
import time
from urllib.request import urlopen

HOST = "android.googleapis.com"
PATH = "/attestation/status"
URL = f"https://{HOST}{PATH}"


def main() -> None:
    addresses = socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM)
    if not addresses:
        raise RuntimeError("Google endpoint DNS returned no addresses")
    print(f"DNS_OK addresses={len(addresses)}")
    dns_failure_seen = False
    try:
        socket.getaddrinfo("trustmesh-nonexistent-host.invalid", 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        dns_failure_seen = True
    if not dns_failure_seen:
        raise RuntimeError("Reserved .invalid hostname unexpectedly resolved")
    print("DNS_FAILURE_REJECTED")

    context = ssl.create_default_context()
    with socket.create_connection((HOST, 443), timeout=8) as raw:
        with context.wrap_socket(raw, server_hostname=HOST) as tls:
            cert = tls.getpeercert()
            if not cert:
                raise RuntimeError("TLS peer certificate missing")
            print(f"TLS_OK version={tls.version()}")

    # Exercise hostname verification failure against the same live TLS endpoint.
    mismatch_seen = False
    try:
        with socket.create_connection((HOST, 443), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname="trustmesh-invalid-hostname.invalid"):
                pass
    except ssl.SSLCertVerificationError:
        mismatch_seen = True
    if not mismatch_seen:
        raise RuntimeError("Expected TLS hostname verification failure was not observed")
    print("TLS_HOSTNAME_REJECTION_OK")

    # Intentionally constrain the client-side request budget to force a timeout.
    timeout_seen = False
    try:
        with urlopen(URL, timeout=0.000001) as response:
            response.read(1)
    except (TimeoutError, socket.timeout, OSError):
        timeout_seen = True
    if not timeout_seen:
        raise RuntimeError("Expected forced client timeout was not observed")
    print("CLIENT_TIMEOUT_INJECTED")

    # Recovery: repeat against Google's real endpoint with a normal deadline.
    started = time.monotonic()
    with urlopen(URL, timeout=20) as response:
        if response.status != 200:
            raise RuntimeError(f"Google status endpoint returned HTTP {response.status}")
        payload = json.loads(response.read(8 * 1024 * 1024).decode("utf-8"))
        cache_control = response.headers.get("Cache-Control", "")
    entries = payload.get("entries") if isinstance(payload, dict) else None
    if not isinstance(entries, dict):
        raise RuntimeError("Google response did not contain an entries object")
    for serial, item in entries.items():
        if not isinstance(serial, str) or not isinstance(item, dict):
            raise RuntimeError("Google revocation entry has invalid shape")
        if item.get("status") not in {"REVOKED", "SUSPENDED"}:
            raise RuntimeError("Google revocation entry has an unknown status")
    print(
        f"RECOVERY_OK entries={len(entries)} elapsed_seconds={time.monotonic()-started:.3f} "
        f"cache_control={cache_control!r}"
    )


if __name__ == "__main__":
    main()
