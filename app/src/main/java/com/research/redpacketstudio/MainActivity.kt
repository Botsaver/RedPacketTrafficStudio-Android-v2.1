package com.research.redpacketstudio

import android.Manifest
import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var db: ResearchDb
    private val ioExecutor = Executors.newSingleThreadExecutor()

    private var pendingSessionName: String = "Session-1"
    private var pendingTargetPackage: String = "com.wejoy.weplay"
    private var pendingExportContent: String = ""
    private var pendingExportPcapFile: File? = null
    private var pendingStreamMode: String = ""

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == RESULT_OK) {
            launchVpnServiceNow(pendingTargetPackage, pendingSessionName)
        } else {
            Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val openFilesLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> ->
        if (uris.isEmpty()) return@registerForActivityResult
        val sessionName = pendingSessionName
        ioExecutor.execute {
            val summary = processImportedUris(uris, sessionName)
            runOnUiThread {
                Toast.makeText(this, summary, Toast.LENGTH_LONG).show()
                webView.evaluateJavascript("window.onNativeRefresh && window.onNativeRefresh()", null)
            }
        }
    }

    private val createReportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("*/*")
    ) { uri: Uri? ->
        if (uri == null) return@registerForActivityResult
        val pcapFile = pendingExportPcapFile
        val streamMode = pendingStreamMode
        val content = pendingExportContent
        pendingExportPcapFile = null
        pendingStreamMode = ""
        ioExecutor.execute {
            try {
                contentResolver.openOutputStream(uri)?.use { out ->
                    when {
                        pcapFile != null && pcapFile.exists() -> pcapFile.inputStream().use { it.copyTo(out) }
                        streamMode == "red_packet_zip" -> AnalysisEngine.streamRedPacketZip(db, out)
                        streamMode == "red_packet_json" -> AnalysisEngine.streamRedPacketOnlyJson(db, out)
                        streamMode == "decoded_json" -> AnalysisEngine.streamDecodedCaptureJson(db, out)
                        streamMode == "all_jsonl" -> AnalysisEngine.streamAllPacketsJsonl(db, out)
                        else -> out.write(content.toByteArray(StandardCharsets.UTF_8))
                    }
                }
                runOnUiThread {
                    Toast.makeText(this, "Downloaded & saved cleanly", Toast.LENGTH_SHORT).show()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    Toast.makeText(this, "Export error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        db = ResearchDb(this)

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        webView = WebView(this)
        setContentView(webView)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
            allowContentAccess = false
            cacheMode = WebSettings.LOAD_NO_CACHE
            builtInZoomControls = false
        }
        webView.webChromeClient = object : WebChromeClient() {
            override fun onConsoleMessage(consoleMessage: android.webkit.ConsoleMessage?): Boolean {
                val msg = consoleMessage?.message() ?: ""
                if (consoleMessage?.messageLevel() == android.webkit.ConsoleMessage.MessageLevel.ERROR) {
                    runOnUiThread { Toast.makeText(this@MainActivity, "UI Error: $msg", Toast.LENGTH_LONG).show() }
                }
                return super.onConsoleMessage(consoleMessage)
            }
        }
        webView.addJavascriptInterface(StudioBridge(this, db), "StudioNative")
        webView.loadUrl("file:///android_asset/index.html")
    }

    fun requestStartVpnCapture(targetPkg: String, sessionName: String) {
        pendingTargetPackage = targetPkg
        pendingSessionName = sessionName
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            launchVpnServiceNow(targetPkg, sessionName)
        }
    }

    private fun launchVpnServiceNow(targetPkg: String, sessionName: String) {
        val intent = Intent(this, TrafficCaptureVpnService::class.java).apply {
            action = TrafficCaptureVpnService.ACTION_START
            putExtra(TrafficCaptureVpnService.EXTRA_TARGET_PACKAGE, targetPkg)
            putExtra(TrafficCaptureVpnService.EXTRA_SESSION_NAME, sessionName)
        }
        ContextCompat.startForegroundService(this, intent)
        Toast.makeText(this, "Live traffic capture started for $targetPkg", Toast.LENGTH_SHORT).show()
        webView.postDelayed({
            webView.evaluateJavascript("window.onNativeRefresh && window.onNativeRefresh()", null)
        }, 500)
    }

    fun stopVpnCapture() {
        val intent = Intent(this, TrafficCaptureVpnService::class.java).apply {
            action = TrafficCaptureVpnService.ACTION_STOP
        }
        startService(intent)
        Toast.makeText(this, "Stopping live capture...", Toast.LENGTH_SHORT).show()
        webView.postDelayed({
            webView.evaluateJavascript("window.onNativeRefresh && window.onNativeRefresh()", null)
        }, 500)
    }

    private fun resolveLatestPcapFile(): File? {
        val memPath = TrafficCaptureVpnService.currentPcapPath
        if (memPath.isNotBlank()) {
            val f = File(memPath)
            if (f.exists() && f.length() > 0L) return f
        }
        try {
            val arr = db.queryToJsonArray(
                "SELECT original_uri FROM artifacts WHERE artifact_type = 'live_pcap' ORDER BY id DESC LIMIT 5"
            )
            for (i in 0 until arr.length()) {
                val p = arr.getJSONObject(i).optString("original_uri", "")
                if (p.isNotBlank()) {
                    val f = File(p)
                    if (f.exists() && f.length() > 0L) return f
                }
            }
        } catch (_: Exception) {}
        val dir = getExternalFilesDir(null) ?: filesDir
        return dir.listFiles { file -> file.name.endsWith(".pcap") && file.length() > 0L }
            ?.maxByOrNull { it.lastModified() }
    }

    fun launchPcapExporter() {
        val f = resolveLatestPcapFile()
        if (f == null) {
            Toast.makeText(this, "No saved PCAP file found on device", Toast.LENGTH_SHORT).show()
            return
        }
        pendingExportPcapFile = f
        createReportLauncher.launch(f.name)
    }

    fun launchFileImporter(sessionName: String) {
        pendingSessionName = sessionName
        openFilesLauncher.launch(arrayOf("*/*"))
    }

    fun launchReportExporter(fileName: String, content: String) {
        pendingExportPcapFile = null
        pendingStreamMode = ""
        pendingExportContent = content
        createReportLauncher.launch(fileName)
    }

    fun launchStreamExporter(mode: String, fileName: String) {
        pendingExportPcapFile = null
        pendingExportContent = ""
        pendingStreamMode = mode
        createReportLauncher.launch(fileName)
    }

    fun shareStreamedFile(mode: String, fileName: String) {
        ioExecutor.execute {
            try {
                val outFile = File(cacheDir, fileName)
                outFile.outputStream().use { out ->
                    when (mode) {
                        "red_packet_zip" -> AnalysisEngine.streamRedPacketZip(db, out)
                        "red_packet_json" -> AnalysisEngine.streamRedPacketOnlyJson(db, out)
                        "all_jsonl" -> AnalysisEngine.streamAllPacketsJsonl(db, out)
                        else -> AnalysisEngine.streamDecodedCaptureJson(db, out)
                    }
                }
                val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", outFile)
                val mimeType = if (mode == "red_packet_zip") "application/zip" else "application/json"
                runOnUiThread {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = mimeType
                        putExtra(Intent.EXTRA_SUBJECT, fileName)
                        putExtra(Intent.EXTRA_STREAM, uri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    startActivity(Intent.createChooser(intent, "Share $fileName"))
                }
            } catch (e: Exception) {
                runOnUiThread {
                    Toast.makeText(this, "Share error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    fun sendEventMarker(label: String) {
        val intent = Intent(this, TrafficCaptureVpnService::class.java).apply {
            action = TrafficCaptureVpnService.ACTION_MARK_EVENT
            putExtra(TrafficCaptureVpnService.EXTRA_MARKER_LABEL, label)
        }
        startService(intent)
        Toast.makeText(this, "Marked: $label", Toast.LENGTH_SHORT).show()
    }

    private fun resolveDisplayName(uri: Uri): String {
        contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) return c.getString(idx)
        }
        return uri.lastPathSegment ?: "imported_file"
    }

    private fun processImportedUris(uris: List<Uri>, sessionName: String): String {
        val sessionId = db.getOrCreateSession(sessionName)
        var importedFiles = 0
        var totalPackets = 0
        var totalApkEntries = 0

        for (uri in uris) {
            try {
                val fileName = resolveDisplayName(uri)
                val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: continue
                val sha = Redactor.sha256(bytes)
                val lower = fileName.lowercase(Locale.US)
                val type = when {
                    lower.endsWith(".pcap") -> "pcap"
                    lower.endsWith(".pcapng") -> "pcapng"
                    lower.endsWith(".har") -> "har"
                    lower.endsWith(".json") -> "json"
                    lower.endsWith(".jsonl") -> "jsonl"
                    lower.endsWith(".apk") || lower.endsWith(".zip") -> "apk"
                    lower.endsWith(".py") -> "python_script"
                    else -> "txt_hex"
                }

                val artifactId = db.registerArtifact(
                    sessionId, uri.toString(), fileName, type, bytes.size.toLong(), sha, "processing"
                )
                importedFiles++

                when (type) {
                    "pcap", "pcapng" -> {
                        val pkts = PacketDecoders.ingestPcap(bytes, artifactId, sessionId)
                        totalPackets += db.insertPackets(pkts)
                        db.updateArtifactSummary(artifactId, "indexed", JSONObject().put("packets", pkts.size).toString())
                    }
                    "har" -> {
                        val pkts = PacketDecoders.ingestHar(String(bytes, StandardCharsets.UTF_8), artifactId, sessionId)
                        totalPackets += db.insertPackets(pkts)
                        db.updateArtifactSummary(artifactId, "indexed", JSONObject().put("packets", pkts.size).toString())
                    }
                    "json", "jsonl" -> {
                        val pkts = PacketDecoders.ingestJsonOrJsonl(String(bytes, StandardCharsets.UTF_8), fileName, artifactId, sessionId)
                        totalPackets += db.insertPackets(pkts)
                        db.updateArtifactSummary(artifactId, "indexed", JSONObject().put("packets", pkts.size).toString())
                    }
                    "apk" -> {
                        val (entries, sum) = ApkResourceIndexer.indexApkBytes(bytes, artifactId)
                        totalApkEntries += db.insertApkEntries(entries)
                        db.updateArtifactSummary(artifactId, "indexed", sum.toString())
                    }
                    "python_script" -> {
                        val (entries, cat) = ApkResourceIndexer.inspectPythonScript(String(bytes, StandardCharsets.UTF_8), fileName, artifactId)
                        totalApkEntries += db.insertApkEntries(entries)
                        for (c in cat) db.addCatalogueEntry(artifactId, c)
                        db.updateArtifactSummary(artifactId, "indexed", JSONObject().put("refs", entries.size).put("catalogue", cat.size).toString())
                    }
                    else -> {
                        val pkts = PacketDecoders.ingestTxtOrHex(String(bytes, StandardCharsets.UTF_8), fileName, artifactId, sessionId)
                        totalPackets += db.insertPackets(pkts)
                        db.updateArtifactSummary(artifactId, "indexed", JSONObject().put("packets", pkts.size).toString())
                    }
                }
            } catch (_: Exception) {}
        }
        return "Imported $importedFiles file(s): $totalPackets packets, $totalApkEntries APK/code refs"
    }

    fun importBuiltInDemoFixture() {
        val raw = assets.open("sample_fixture.json").bufferedReader().use { it.readText() }
        val root = JSONObject(raw)
        val sessions = root.getJSONArray("sessions")
        for (s in 0 until sessions.length()) {
            val so = sessions.getJSONObject(s)
            val sName = so.getString("name")
            val sid = db.getOrCreateSession(sName, "Offline verification fixture")
            val jsonText = so.getJSONArray("packets").toString()
            val bytes = jsonText.toByteArray(StandardCharsets.UTF_8)
            val aid = db.registerArtifact(sid, "asset://sample_fixture.json#$sName", "$sName.json", "json", bytes.size.toLong(), Redactor.sha256(bytes), "indexed")
            val pkts = PacketDecoders.ingestJsonOrJsonl(jsonText, "$sName.json", aid, sid)
            db.insertPackets(pkts)
            db.updateArtifactSummary(aid, "indexed", JSONObject().put("packets", pkts.size).toString())
        }
        val apkArr = root.optJSONArray("apk_refs")
        if (apkArr != null) {
            val sid = db.getOrCreateSession("Demo-Session-A")
            val aid = db.registerArtifact(sid, "asset://sample_fixture.json#apk", "sample_bundle_index.apk", "apk", 1024, "demo-apk-fixture", "indexed")
            val list = mutableListOf<ApkEntryRecord>()
            for (i in 0 until apkArr.length()) {
                val o = apkArr.getJSONObject(i)
                list.add(ApkEntryRecord(aid, o.getString("path"), o.getString("category"), o.getInt("line"), o.getString("symbol"), o.getString("snippet")))
            }
            db.insertApkEntries(list)
        }
    }

    override fun onDestroy() {
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    fun copyToClipboard(label: String, text: String) {
        if (text.isBlank()) {
            Toast.makeText(this, "Nothing to copy", Toast.LENGTH_SHORT).show()
            return
        }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        // Keep clipboard payload safe from Android Binder TransactionTooLargeException
        val safeText = if (text.length > 200_000) text.take(200_000) + "\n...[truncated for clipboard; use Share or Save for full file]" else text
        cm.setPrimaryClip(ClipData.newPlainText(label, safeText))
        Toast.makeText(this, "Copied (${safeText.length} chars)", Toast.LENGTH_SHORT).show()
    }

    fun shareTextContent(title: String, text: String, fallbackFileName: String = "red_packet_share.txt") {
        if (text.isBlank()) {
            Toast.makeText(this, "Nothing to share", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            if (text.length > 80_000) {
                val outFile = File(cacheDir, fallbackFileName)
                outFile.writeText(text, StandardCharsets.UTF_8)
                val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", outFile)
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, title)
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                startActivity(Intent.createChooser(intent, title))
            } else {
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, title)
                    putExtra(Intent.EXTRA_TEXT, text)
                }
                startActivity(Intent.createChooser(intent, title))
            }
        } catch (e: Exception) {
            Toast.makeText(this, "Share error: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    fun shareLivePcapFile() {
        val f = resolveLatestPcapFile()
        if (f == null) {
            Toast.makeText(this, "No saved PCAP file found on device", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", f)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "application/vnd.tcpdump.pcap"
                putExtra(Intent.EXTRA_SUBJECT, f.name)
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(intent, "Share ${f.name}"))
        } catch (e: Exception) {
            Toast.makeText(this, "Share PCAP error: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

}
