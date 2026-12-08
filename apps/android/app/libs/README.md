# Go Mobile Bridge AAR Artifact

`proxybridge.aar` is generated from `../../pkg/bridge` via `gomobile bind` and is intentionally ignored in git.

Generate locally (requires Android SDK + NDK + `gomobile`):

```sh
gomobile bind -v -target=android/arm64 -androidapi 26 -o apps/android/app/libs/proxybridge.aar ./pkg/bridge
```

In CI, `.github/workflows/android.yml` builds `proxybridge.aar` before running `./gradlew testDebugUnitTest assembleDebug`.

Note: System-wide Android `VpnService` / Split Tunneling is intentionally deferred to Phase M6.2.
