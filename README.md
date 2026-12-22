# Red Packet Traffic Research Studio (Android APK Project v2.0)

Per-app live local traffic inspector and offline protocol studio for Android (targeting `com.wejoy.weplay`, `com.wejoy.weplay.ar`, or any selected app).

- **All-traffic local VpnService capture:** Captures and passes through both **TCP and UDP** (DNS, TLS SNI/ALPN, HTTP/1.1, WebSocket, UDP/KCP, QUIC, gzip/zlib, custom binary frames, and schema-free Protobuf wire format) while exporting a standard `.pcap` file.
- **Inspection only:** Does not inject, modify, or replay packets, and auto-redacts Authorization headers, cookies, and tokens.
- **Offline import included:** Also imports `.pcap`, `.pcapng`, `.har` (including decrypted HTTPS + WebSocket exports), `.json`/`.jsonl`, `.txt` hex dumps, `.py` scripts, and `.apk` files.

## Build the APK via GitHub Actions
1. Unzip and push all files (including `.github/workflows/build-apk.yml`) to a GitHub repository.
2. Open **Actions** -> **Build Red Packet Traffic Studio APK** -> click **Run workflow** (or push to `main`).
3. Download `RedPacketTrafficStudio-debug-apk` from the workflow **Artifacts** section and install `app-debug.apk`.
