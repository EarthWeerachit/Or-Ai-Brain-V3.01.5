# Or AI Brain V3.01.5 — Function Supervisor Reference Package

This package is a standalone reference implementation for the proposed V3.01.5 Function Supervisor architecture. It is **not** a merged build of the user's full V3.01.2 repository and is **not production-certified**. The supplied code fragment has been integrated into this package's contracts and validation layer.

## What was integrated from the supplied source

- Added `src/or_ai_brain/__init__.py` with package version `3.01.5`.
- Replaced the basic contracts with the typed `ArgSpec`, validated `ToolDefinition`, deeply immutable `ToolProposal`, canonical UTC timestamps, serialization helpers, and operation digest.
- Preserved compatibility for the existing Supervisor validator through `ToolDefinition.allowed_argument_keys` and `required_argument_keys` properties derived from `ArgSpec`.
- Expanded controlled exceptions (`ConfigError`, `StorageError`, `StorageConflict`, `AuthenticationError`, and `AdapterValidationError` included).
- Updated all three Generator registrations to declare strict argument schemas.
- Updated proposal validation to check argument type, required/unknown keys, numeric bounds, string length, choices, and maximum serialized input size before invoking an adapter.
- Tightened approval request typing so a critical `REVIEW` request cannot be approved through the ordinary `APPROVAL` path.
- Changed idempotency comparison to use an operation digest, so the same operation with a new request ID is coalesced while a reused key with different operation content is denied.
- Added UTC permit timestamp parsing and fail-closed environment secret validation.

## Security model

- The Reasoning Engine may create a `ToolProposal`; it must not invoke adapters directly.
- Only the `FunctionSupervisor` authorization path may issue a permit.
- The `ExecutionController` consumes a signed, expiring, one-time permit before dispatch.
- Policy is evaluated before authorization and re-evaluated at execution time.
- Audit integrity must be intact before an execution with external side effects starts.
- Unknown tools, disabled tools, invalid schemas, and missing permissions are denied by default.
- Video generation is critical-risk in the default profile and requires privileged review.
- Image generation requires ordinary approval by default.
- Prompt generation is local and low risk in the default profile.
- ODPE V5 stores signed registry/policy snapshots for recovery and comparison only. It does not issue permits, approve requests, or execute tools.

## Generator integration boundary

`register_generator_tools()` accepts two trusted callbacks:

- `video_submitter(payload, context)`: wire this to the existing V3.01.2 Safe Video Pipeline / `SafeVideoGeneratorService` boundary.
- `image_generator(payload, context)`: wire this to a trusted Image Safe Pipeline that performs prompt moderation, provider controls, output checks, and audit.

The Supervisor adapter must **not** call an unrestricted ComfyUI HTTP endpoint or a raw image provider endpoint. The Wan2.1 adapter uses the reference profile of 16 FPS, 4n+1 frame counts, maximum 832×480 dimensions, and 81 frames. Validate the deployed workflow JSON, ComfyUI node versions, model license, and actual node contracts before enabling a live backend.

The local Prompt Generator only composes prompt text. It does not itself render an image or video.

## Correct POSIX shell directory setup

The original brace-expansion command failed under `/bin/sh`, because POSIX `sh` does not guarantee Bash brace expansion. Use explicit paths instead:

```sh
mkdir -p src/or_ai_brain/function_supervisor/generators
mkdir -p src/odpe_v5/supervisor_backup
mkdir -p tests deploy
```

## Quick start

```sh
python -m venv .venv
. .venv/bin/activate              # POSIX shell
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install --no-build-isolation -e . --no-deps
cp .env.example .env
# Replace every placeholder with independent random secrets before use.
pytest -q
```

The package does not automatically load `.env`; the environment must be supplied to the process (for example through Docker Compose `env_file` or a secret manager). Do not commit `.env`.

## V3.01.2 integration sequence

1. Add this package's `src/or_ai_brain/function_supervisor` and `src/odpe_v5/supervisor_backup` into a separate integration branch; do not overwrite the V3.01.2 baseline.
2. Add the repository-level `src/or_ai_brain/__init__.py` only if the project does not already define it; preserve the existing version/package metadata where applicable.
3. Build the Supervisor with callbacks that target the existing Safe Video Pipeline and a trusted Image Safe Pipeline.
4. Route every Function/Tool request through `ToolCallingDispatcher.propose()` and execute only after an `ALLOW` decision and permit are returned. For pending approvals/reviews, use the server-stored request and the relevant approver permission.
5. Remove or block any alternate direct route from Reasoning Engine to adapters.
6. Run the full existing V3.01.2 regression suite plus this package's tests, then live integration, failure-injection, and security testing.

## Production work still required

- Replace in-memory approval and permit registries with durable transactional storage and database-level one-time permit consumption.
- Replace in-memory idempotency maps with durable unique constraints and a defined replay/result-retention policy.
- Supply real authenticated user/reviewer dependencies. The test `Principal` is not an identity provider.
- For strict permission revocation, inject a trusted live principal/authorization resolver and re-check it at execution time.
- Use multi-process-safe audit append storage or a SIEM-backed append service.
- Run generator adapters inside bounded workers/containers; implement provider-side cancellation and idempotency.
- Add production image/video moderation and output verification.
- Run penetration, load, failure-injection, and restore tests.

## Validation status

See `TEST_REPORT.txt`. Unit tests and local package installation are validated in this isolated reference package only. This does not prove integration with the actual V3.01.2 repository or live external Generator backends.

## Minimal Android debug app

The repository also contains a minimal Android/Gradle shell in `android/`. It builds an independently signed debug APK with package name `com.orai.brain`.

```bash
cd android
./gradlew assembleDebug
```

The debug APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`.

The GitHub Actions workflow `.github/workflows/android-apk.yml` can build the APK and publish it as the `Builder.APK_output` artifact.
