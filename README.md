# Red Packet Traffic Research Studio (Android APK Project v2.0)

Per-app live local traffic inspector and offline protocol studio for Android (targeting `com.wejoy.weplay`, `com.wejoy.weplay.ar`, or any selected app).

- **All-traffic local VpnService capture:** Captures and passes through both **TCP and UDP** (DNS, TLS SNI/ALPN, HTTP/1.1, WebSocket, UDP/KCP, QUIC, gzip/zlib, custom binary frames, and schema-free Protobuf wire format) while exporting a standard `.pcap` file.
- **Inspection only:** Does not inject, modify, or replay packets, and auto-redacts Authorization headers, cookies, and tokens.
- **Offline import included:** Also imports `.pcap`, `.pcapng`, `.har` (including decrypted HTTPS + WebSocket exports), `.json`/`.jsonl`, `.txt` hex dumps, `.py` scripts, and `.apk` files.

## Build the APK via GitHub Actions
1. Unzip and push all files (including `.github/workflows/build-apk.yml`) to a GitHub repository.
2. Open **Actions** -> **Build Red Packet Traffic Studio APK** -> click **Run workflow** (or push to `main`).
3. Download `RedPacketTrafficStudio-debug-apk` from the workflow **Artifacts** section and install `app-debug.apk`.


## Automatic red-packet room monitoring (v3.5.0, build 14)

Starting **Start Capture** now starts two coordinated components:

1. The existing per-app VPN capture and KCP decoder (unchanged).
2. An embedded Python watcher based on the supplied `pass.py`, using its configured UDP/KCP gateway and existing authentication/protocol implementation.

The watcher waits for `1001:9` global red-packet notifications, extracts the `voice_room` `rid`, sends the observed `16:14` room lookup, and on a successful lookup sends `2:4` room join. It then keeps the existing room decoders active for `f2047.f8`, `2053`, `28`, and the other existing room events. Watcher events are imported into the existing packet database and shown through the existing packet views. Stopping capture stops the watcher.

The watcher uses a separate authenticated UDP/KCP client session, as implemented by `pass.py`; it does not hijack or reuse WePlay's VPN socket. It does not send `2:41` rain-claim requests.

### Build APK

Push the project to GitHub and run **Actions → Build Red Packet Traffic Studio APK → Run workflow**. The workflow runs the unit tests and builds `app-debug.apk` as an artifact. This source package has not been compiled in this environment because an Android SDK/Gradle installation is unavailable here.
