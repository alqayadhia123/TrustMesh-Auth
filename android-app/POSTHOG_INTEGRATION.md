# PostHog Android integration

Set POSTHOG_PROJECT_TOKEN in the local .env file or build-secret manager. It must be the PostHog project ingestion token (phc_), never a Personal API Key or Admin API Key. Do not commit the real token. With an empty token, analytics remains disabled.

PostHog initializes in TrustMeshApplication using https://us.i.posthog.com. Session Replay, automatic lifecycle/screen/deep-link capture, push subscriptions, surveys, default person properties, and GeoIP enrichment are disabled. No PostHog network interceptor is installed on verifier traffic.

Events: trustmesh_app_opened (wired at startup), trustmesh_enrollment_started, trustmesh_enrollment_completed, trustmesh_attestation_result, trustmesh_verification_completed, trustmesh_error_occurred (typed facade only; call-site integration remains pending).

Never capture private keys, raw attestation chains, challenges, biometrics, tokens, phone/SIM data, persistent device identifiers, raw HTTP payloads, or exception messages. Do not enable Session Replay on enrollment, biometric, verification, or evidence-export screens without a separate masking review and physical-device validation. No event delivery is claimed until the app is run online and the event is observed in PostHog project 825715.
