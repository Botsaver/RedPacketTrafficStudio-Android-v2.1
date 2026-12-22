package com.research.redpacketstudio

import android.Manifest
import android.annotation.SuppressLint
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
        val content = pendingExportContent
        pendingExportPcapFile = null
        ioExecutor.execute {
            try {
                contentResolver.openOutputStream(uri)?.use { out ->
                    if (pcapFile != null && pcapFile.exists()) {
                        pcapFile.inputStream().use { it.copyTo(out) }
                    } else {
                        out.write(content.toByteArray(StandardCharsets.UTF_8))
                    }
                }
                runOnUiThread {
                    Toast.makeText(this, "Saved cleanly", Toast.LENGTH_SHORT).show()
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
        webView.webChromeClient = WebChromeClient()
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

    fun launchPcapExporter() {
        val path = TrafficCaptureVpnService.currentPcapPath
        if (path.isBlank()) {
            Toast.makeText(this, "No live PCAP captured yet", Toast.LENGTH_SHORT).show()
            return
        }
        val f = File(path)
        if (!f.exists()) {
            Toast.makeText(this, "PCAP file not found", Toast.LENGTH_SHORT).show()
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
        pendingExportContent = content
        createReportLauncher.launch(fileName)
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
}
