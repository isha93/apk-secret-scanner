---
name: apk-secret-scanner
description: Find leaked API keys and secrets in a repo, APK, AAB, XAPK or IPA with the apk-secret-scanner CLI, explain the impact, and help fix them (rotate, move to a server, lock down the rules) until the security level reaches LV 3. Use when the user asks to check an app or repo for leaked keys or secrets, before a release, after adding a third-party API (payments, AI, Supabase, Firebase, Slack, etc.), when a key may have leaked, or to add secret scanning to CI.
---

# APK Secret Scanner

Scan, explain, fix, scan again. The goal is to move the project up the levels:
LV 0 Bocor → LV 1 Waspada → LV 2 Rapi → LV 3 Terkunci.

## Hard rules
- Never print, log, commit or paste a full secret. Use the `masked` value and the `fingerprint` from the report.
- Never call a provider's API with a found key, not even to check whether it still works. That is using someone's credential.
- Only scan code and apps the user owns or has permission to test.
- Rotating a key happens in the provider's dashboard and is the user's job. Tell them exactly where; do not claim it is done.
- Removing a key from code does not un-leak it: shipped app versions and git history still have it. Rotation is the fix; code changes stop the next leak.

## 1. Get the CLI
```bash
command -v apk-secret-scanner || cargo install --git https://github.com/isha93/apk-secret-scanner --locked
```
No Rust? Download the binary for the platform from the GitHub releases page of isha93/apk-secret-scanner.

## 2. Scan
```bash
apk-secret-scanner <path> -f json --fail-on none
```
`<path>` is the repo folder (default `.`) and/or a built `.apk`, `.aab`, `.xapk` or `.ipa`. For mobile apps, scan both the repo and the release build: build config can inject keys that never appear in source.

Read from the JSON: `level`, `counts`, and each finding's `severity`, `name`, `masked`, `locations`, `impact`, `fix`, `fingerprint`.

## 3. Report to the user
Start with the level and the next quest, then the findings grouped by severity, most severe first. For each: name, masked value, location (`path:line`), what an attacker can do with it, and the fix steps. Keep it short and concrete.

## 4. Fix, by severity
**🔴 critical (Ganti sekarang)**
1. Tell the user to revoke and recreate the key in the named dashboard now, and to check billing and logs.
2. Move the call that needs the key to a backend or edge function (Supabase Edge Function, Firebase Function, their own API). The app calls that endpoint instead.
3. Remove the key from source, build config (`build.gradle`, `Info.plist`, `.xcconfig`, `local.properties`, `app.json`, `.env` bundled into JS) and CI logs. Read secrets from environment or a secret manager on the server.
4. Add the file to `.gitignore` if it holds secrets.

**🟠 review (Perlu dicek)**: remove test keys, OAuth client secrets and `.env` / keystore files from the release build and the repo. For an AWS access key ID, look for the matching secret nearby and treat the pair as critical if found.

**🔵 normal (Normal di app)**: the key is meant to be public, but the rules behind it protect the data. Walk the user through:
- Google / Firebase API key: restrict to the app's package name and signing certificate, and allow only the APIs the app needs (no paid APIs such as Gemini open).
- Supabase: RLS on every table exposed through the API, no `using (true)` policies on private data; run Security Advisor.
- Firebase Realtime Database: no `".read": true` / `".write": true` on private data.

Only after the user confirms they checked a 🔵 finding, add its fingerprint to `.secret-scanner-ignore` with a comment saying what was checked:
```
3fa1c09b2e7d  # Google key dibatasi ke package app dan API Maps
```

## 5. Scan again
Re-run the scan, show the new level, and name the next quest. A clean report does not prove the app is safe: keys that are encrypted, split, or fetched at runtime are not detected, and database rules are not tested.

## 6. Keep it from coming back
Offer to add the GitHub Action, which comments the report on every PR and fails the build on 🔴:
```yaml
name: Secret scan
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: isha93/apk-secret-scanner@main
        with:
          path: .
          fail-on: critical
```
To scan the built app too, build it in an earlier step and pass both paths, for example `path: . app/build/outputs/apk/release/app-release.apk`.
