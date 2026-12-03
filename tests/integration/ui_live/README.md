# Browser fixtures UI LIVE

`browser_fixtures.py` builds the selected frontend using the installed Vite/React
plugin and drives real Chrome with Playwright. It runs the D01 JSON, policy and
profile editor paths by clicks and input, captures outgoing mutations and GET
roundtrips, and compares the full Candidate with an independent name-only oracle.

All browser HTTP/API requests are fulfilled from the build/in-memory fixture or
aborted. WebSockets are local mocks and never connect to a server. No preview
server, SSH, VM, live firewall API, product edits, `web/dist` writes, credential
dumps, HAR, trace, or storage state are used. The bearer value is generated only
in memory and entered through the UI; evidence redacts it.

Example (PowerShell; use a **new output path** each run):

```powershell
python D:/KLTN_M2/tests/integration/ui_live/browser_fixtures.py `
  --task-id UI-D01-002 `
  --source D:/KLTN_M2 `
  --output D:/KLTN/artifacts/ui-live-20261202T115440Z/ui_fixture/attempt-01 `
  --playwright-library D:/KLTN/artifacts/system-m1-m4-20261201T105700Z/attempts/02/tools/python
```

Optional `--cases D01-json D01-policy D01-profile` selects explicitly listed
paths. `--chrome` and `--seed` select existing local executable/data files.
The bundled seed is frontend fixture data with intentional unknown nested
fields; it is **not** backend-validated configuration and must not be deployed.

Evidence includes source/build/browser identities, per-case steps/screenshots,
before/after payloads, semantic differences, sanitized network/console errors,
and cleanup. Expected 503s for unmodeled health panels are fixture declarations,
not actual appliance health. Unknown requests are errors. Source manifests are
compared before/after; exact browser process handles verify exit on Windows.

These results only cover FIXTURE. D01 LIVE/CLONE remains NOT_RUN until separately
assigned and executed against the verified runtime. Do not infer full product
acceptance from passing this harness. Preserve failures and review independently.

D01 known-schema core is `d01_core.json`; `validate_seed.go` checks it with the actual config validator, duplicate/unreachable-policy checks and connectivity compile capabilities used by the API. `d01_seed.json` overlays unknown marker fields for browser-only preservation. Every run pins its exact harness as `harness-executed.py`. Keep original baseline failures; run task IDs must be passed explicitly.
