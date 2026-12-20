# CLAUDE.md

Rules and quick reference for Signr (`ro.randusoft.signr`), a native macOS IPA signing app targeting macOS 26+

## Build and run

```sh
./build.sh    # compiles Rust core → xcframework, runs xcodegen, builds the app, refreshes the Signr.app symlink
open Signr.app
```

After any Rust change, rerun `./build.sh` (or `rust/build-xcframework.sh` alone) to regenerate the xcframework and UniFFI bindings

Tests:

```sh
xcodebuild -scheme Signr -destination 'platform=macOS,arch=arm64' test
cd rust && cargo test -p plume_core --features tweaks -p omnisette -p native_anisette -p signr_core
```

## Workflow

- Commit and push after each change
- Branch: `master`, remote: `https://github.com/rursache/Signr`

## Layout

- `app/`: Swift sources (App, Model, Views, Bridge)
- `rust/signr_core/`: thin async Rust facade exposed via UniFFI
- `rust/vendor/`: vendored PlumeImpactor crates (edited locally, no upstream sync expected)
- `Tests/`: FFI round-trip tests
- `rust/build/` and `Signr.xcodeproj` are gitignored and recreated by the build

## Key constraints

- **Non-sandboxed**: talking to `usbmuxd` is incompatible with the App Sandbox, so `ENABLE_APP_SANDBOX = NO`
- **Swift 5 language mode**: UniFFI 0.31 generated bindings are not Swift 6 strict-concurrency clean; `build-xcframework.sh` patches vtable pointer declarations with `nonisolated(unsafe)` as a workaround
- **Vendored crates**: do not run `cargo update` without reviewing changes and retesting the full FFI round-trip
- **Anisette has two tiers** (`plume_core/src/auth/anisette_data.rs`): native AOSKit (`native_anisette`) → opt-in remote anisette-v3 that must run Mac ADI (default `https://mac-ani.jkcoxson.com`). macOS 27 blocks the native tier outright (`com.apple.ak.anisette.xpc` refuses every process regardless of signing), so it lands on remote there; macOS 26 and earlier still use native
- **Remote tier mirrors AltServer**: GSA and 2FA requests send the server's `/v3/client_info` user agent verbatim and its client-info with only the OS token respelled (see below), with `X-Xcode-Version 27.0 (27A5218g)`, `X-Apple-App-Info com.apple.gs.xcode.auth` and `Connection: close`, while developer services keep `User-Agent Xcode` and `11.2 (11B41)`; state lives in `anisette/servers/<host>/state.plist`, keyed by the client-info it was provisioned under, only `AnisetteData::new` may provision a new identity, and Android or Windows servers are refused before Apple is contacted
- **Client-info Apple sees** (`AnisetteData::apple_client_info`): the agent must be `com.apple.AuthKit/1 (com.apple.akd/1.0)` (HTTP 503 for `com.apple.dt.Xcode` since Sept 2026) and the OS must be spelled `Mac OS X;` (HTTP 503 for `macOS;` on 12 and later since Nov 2026, HTTP 403 for any other spelling or a lowercased client-info). Both tiers are rewritten on the way out, the identity checks and the state file keep the provider's own string

## Upstream

Apple changes its GSA edge rules without notice and these projects usually hit and fix it first, so check them before touching `plume_core/src/auth/`, `omnisette` or `native_anisette`:

- **AltServer / AltStore Classic** (`altstoreio/AltStore`, branch `classic`): `AltServer/Anisette Data/AnisetteDataManager.swift` (native AOSKit) and `RemoteAnisetteDataFetcher.swift` (anisette-v3 client). The public tree lags the shipped app, so also read the release notes in `https://altstore.io/altserver/sparkle-macos.xml`
- **AltSign** (`rileytestut/AltSign`, branch `notarized`): `AltSign/Sources/ALTAppleAPI+Authentication.swift` holds the GSA, 2FA and app-token request shapes AltServer sends
- **SideStore** (`SideStore/SideStore`, its AltSign fork and the `ani.sidestore.io` servers): its issues often carry the first credential-free repro of a new Apple rule
- **PlumeImpactor** (`claration/Impactor`): where `rust/vendor/` came from, there is no sync so port its auth fixes by hand
- Also worth a look: iloader (`nab138/iloader`) and its `isideload` crate, AltServer's live server list `https://cdn.altstore.io/file/altstore/altstore/remote-altservers.json`, and a server's identity via GET `<server>/v3/client_info` plus its `implementation-version` header

## Diagnosing Apple sign-in failures

Apple's GSA edge judges a request on its headers before it reads the body, so a failure can be bisected with curl and no account at all:

- POST an SRP `init` plist for a dummy Apple ID (e.g. `probe-nobody@example.com`) to `https://gsa.apple.com/grandslam/GsService2` and change one header at a time
- An HTML 503 or 403 means the edge refused the header set, HTTP 200 with an `ec` in the plist means it got through to GrandSlam
- Repeat each variant 5 to 10 times, the edge also drops the odd request with a transient 503
- Never probe with the user's Apple ID or password, and stop after a few dozen requests so the IP doesn't get rate limited before a real sign-in
- A real identity's anisette can be pulled from `<server>/v3/get_headers` with the `keychain_identifier` and `adi_pb` in its `state.plist`, never print those two values

## Coding style

- Never use em-dash characters anywhere (in code, comments, strings, docs, or commits); restructure the sentence instead
- Never end a sentence with a period in any written text
- Only add comments for tricky, non-obvious, or hacky code, not on every function, struct, or property
- Keep comments short
- `AppModel` is `@MainActor`; Rust calls run in a `Task { }` and update state back on the main actor
- Prefer `@Observable` and `@State` over `ObservableObject`/`@StateObject` for new model types
- Bridge types (`ProgressBridge`, `DeviceBridge`, `TwoFactorBridge`) are `@unchecked Sendable`, keep them as thin wrappers with no mutable state
