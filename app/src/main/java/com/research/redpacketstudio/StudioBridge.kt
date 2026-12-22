package com.research.redpacketstudio

import android.webkit.JavascriptInterface
import org.json.JSONObject
import java.util.Locale

class StudioBridge(
    private val activity: MainActivity,
    private val db: ResearchDb
) {
    @JavascriptInterface
    fun startLiveCapture(targetPackage: String, sessionName: String) {
        activity.runOnUiThread {
            activity.requestStartVpnCapture(
                targetPackage.ifBlank { "com.wejoy.weplay" },
                sessionName
            )
        }
    }

    @JavascriptInterface
    fun stopLiveCapture() {
        activity.runOnUiThread {
            activity.stopVpnCapture()
        }
    }

    @JavascriptInterface
    fun exportLivePcap() {
        activity.runOnUiThread {
            activity.launchPcapExporter()
        }
    }

    @JavascriptInterface
    fun triggerImportFiles(sessionName: String) {
        activity.runOnUiThread {
            activity.launchFileImporter(sessionName.ifBlank { "Session-1" })
        }
    }

    @JavascriptInterface
    fun loadOfflineDemo(): String {
        return try {
            activity.importBuiltInDemoFixture()
            JSONObject().put("ok", true).toString()
        } catch (e: Exception) {
            JSONObject().put("ok", false).put("error", e.message ?: "error").toString()
        }
    }

    @JavascriptInterface
    fun getDashboard(): String = AnalysisEngine.getDashboardStats(db).toString()

    @JavascriptInterface
    fun getArtifacts(): String =
        db.queryToJsonArray("SELECT * FROM artifacts ORDER BY id DESC").toString()

    @JavascriptInterface
    fun getPackets(query: String, transport: String, status: String, sessionId: Long, limit: Int): String = getPacketsOrdered(query, transport, status, sessionId, limit, "DESC")

    @JavascriptInterface
    fun getPacketsOrdered(query: String, transport: String, status: String, sessionId: Long, limit: Int, orderDir: String): String {
        val where = mutableListOf<String>()
        val args = mutableListOf<String>()
        if (query.isNotBlank()) {
            where.add("(searchable_text LIKE ? OR src LIKE ? OR dst LIKE ? OR service_id LIKE ? OR command_id LIKE ? OR event_id LIKE ?)")
            val q = "%${query.trim()}%"
            repeat(6) { args.add(q) }
        }
        if (transport.isNotBlank() && transport != "ALL") {
            where.add("(transport = ? OR app_protocol LIKE ?)")
            args.add(transport)
            args.add("%$transport%")
        }
        if (status.isNotBlank() && status != "ALL") {
            where.add("decoder_status = ?")
            args.add(status)
        }
        if (sessionId > 0) {
            where.add("session_id = ?")
            args.add(sessionId.toString())
        }
        val whereClause = if (where.isEmpty()) "" else "WHERE " + where.joinToString(" AND ")
        val cap = limit.coerceIn(1, 1000)
        val sql = "SELECT id,artifact_id,session_id,packet_index,timestamp,direction,transport,app_protocol,src,dst,service_id,command_id,event_id,seq_num,payload_size,decoder_status,compression FROM packets $whereClause ORDER BY id ${if (orderDir.equals("ASC", true)) "ASC" else "DESC"} LIMIT $cap"
        return db.queryToJsonArray(sql, args.toTypedArray()).toString()
    }

    @JavascriptInterface
    fun getPacketDetail(packetId: Long): String {
        val arr = db.queryToJsonArray("SELECT * FROM packets WHERE id = ?", arrayOf(packetId.toString()))
        return if (arr.length() > 0) arr.getJSONObject(0).toString() else "{}"
    }

    @JavascriptInterface
    fun decodeRawHexProtobuf(hexInput: String): String {
        val bytes = Redactor.hexToBytes(hexInput)
        if (bytes.isEmpty()) return JSONObject().put("error", "Invalid or empty hexadecimal input").toString()
        val decomp = ProtobufWireDecoder.detectAndDecompress(bytes)
        val wire = ProtobufWireDecoder.decodeWire(decomp.data)
        return JSONObject().apply {
            put("input_bytes", bytes.size)
            put("compression", decomp.method)
            put("protobuf", wire)
            put("generic", ProtobufWireDecoder.decodeGenericBody(bytes))
        }.toString()
    }

    @JavascriptInterface
    fun getTimeline(sessionId: Long): String =
        AnalysisEngine.buildTimeline(db, if (sessionId > 0) sessionId else null).toString()

    @JavascriptInterface
    fun compareSessions(sessionA: Long, sessionB: Long): String =
        AnalysisEngine.compareSessions(db, sessionA, sessionB).toString()

    @JavascriptInterface
    fun searchApkEntries(query: String, category: String): String {
        val where = mutableListOf<String>()
        val args = mutableListOf<String>()
        if (query.isNotBlank()) {
            where.add("(internal_path LIKE ? OR symbol LIKE ? OR snippet LIKE ?)")
            val q = "%${query.trim()}%"
            repeat(3) { args.add(q) }
        }
        if (category.isNotBlank() && category != "ALL") {
            where.add("category = ?")
            args.add(category)
        }
        val wc = if (where.isEmpty()) "" else "WHERE " + where.joinToString(" AND ")
        return db.queryToJsonArray("SELECT * FROM apk_entries $wc ORDER BY id DESC LIMIT 500", args.toTypedArray()).toString()
    }

    @JavascriptInterface
    fun getCatalogue(): String =
        db.queryToJsonArray("SELECT * FROM protocol_catalogue ORDER BY id DESC").toString()

    @JavascriptInterface
    fun addCatalogueJson(jsonStr: String): String {
        return try {
            val o = JSONObject(jsonStr)
            val id = db.addCatalogueEntry(
                null,
                CatalogueHit(
                    sourceRef = o.optString("source_ref", "manual"),
                    protocol = o.optString("protocol", ""),
                    serviceId = o.optString("service_id", ""),
                    commandId = o.optString("command_id", ""),
                    eventId = o.optString("event_id", ""),
                    endpoint = o.optString("endpoint", ""),
                    label = o.optString("label", ""),
                    confidence = o.optString("confidence", "inferred"),
                    notes = o.optString("notes", "")
                )
            )
            JSONObject().put("ok", true).put("id", id).toString()
        } catch (e: Exception) {
            JSONObject().put("ok", false).put("error", e.message).toString()
        }
    }

    @JavascriptInterface
    fun getMappings(): String =
        db.queryToJsonArray("SELECT * FROM evidence_mappings ORDER BY id DESC").toString()

    @JavascriptInterface
    fun addMappingJson(jsonStr: String): String {
        return try {
            val id = db.addEvidenceMapping(JSONObject(jsonStr))
            JSONObject().put("ok", true).put("id", id).toString()
        } catch (e: Exception) {
            JSONObject().put("ok", false).put("error", e.message).toString()
        }
    }

    @JavascriptInterface
    fun previewReport(format: String): String = AnalysisEngine.exportReport(db, format)

    @JavascriptInterface
    fun saveReportToFile(format: String) {
        val content = AnalysisEngine.exportReport(db, format)
        val ext = when (format.lowercase(Locale.US)) {
            "json", "kcp_payloads" -> "json"
            "csv" -> "csv"
            "html" -> "html"
            else -> "md"
        }
        activity.runOnUiThread {
            activity.launchReportExporter("red_packet_research_report.$ext", content)
        }
    }

    @JavascriptInterface
    fun resetWorkspace(): String {
        db.clearAll()
        return JSONObject().put("ok", true).toString()
    }

    @JavascriptInterface
    fun copyText(label: String, text: String) {
        activity.runOnUiThread {
            activity.copyToClipboard(label.ifBlank { "RedPacketStudio" }, text)
        }
    }

    @JavascriptInterface
    fun shareText(title: String, text: String) {
        activity.runOnUiThread {
            activity.shareTextContent(title.ifBlank { "Red Packet Traffic Report" }, text)
        }
    }

    @JavascriptInterface
    fun shareLivePcap() {
        activity.runOnUiThread {
            activity.shareLivePcapFile()
        }
    }

    @JavascriptInterface
    fun shareReport(format: String) {
        val content = AnalysisEngine.exportReport(db, format)
        val ext = when (format.lowercase(Locale.US)) {
            "json", "kcp_payloads" -> "json"
            "csv" -> "csv"
            "html" -> "html"
            else -> "md"
        }
        activity.runOnUiThread {
            activity.shareTextContent("Red Packet Report (.$ext)", content, "red_packet_report.$ext")
        }
    }


    @JavascriptInterface
    fun downloadDecodedJson() {
        activity.runOnUiThread {
            activity.launchStreamExporter("decoded_json", "weplay_decoded_capture.json")
        }
    }

    @JavascriptInterface
    fun shareDecodedJson() {
        activity.runOnUiThread {
            activity.shareStreamedFile("decoded_json", "weplay_decoded_capture.json")
        }
    }

    @JavascriptInterface
    fun downloadAllJsonl() {
        activity.runOnUiThread {
            activity.launchStreamExporter("all_jsonl", "weplay_all_packets.jsonl")
        }
    }

    @JavascriptInterface
    fun shareAllJsonl() {
        activity.runOnUiThread {
            activity.shareStreamedFile("all_jsonl", "weplay_all_packets.jsonl")
        }
    }

    @JavascriptInterface
    fun markEvent(label: String) {
        activity.runOnUiThread {
            activity.sendEventMarker(label.ifBlank { "USER_CLICK" })
        }
    }


    @JavascriptInterface
    fun getRedPacketTabData(): String = AnalysisEngine.getRedPacketTabData(db).toString()

    @JavascriptInterface
    fun downloadRedPacketJson() {
        activity.runOnUiThread {
            activity.launchStreamExporter("red_packet_json", "red_packet_full_decoded.json")
        }
    }

    @JavascriptInterface
    fun shareRedPacketJson() {
        activity.runOnUiThread {
            activity.shareStreamedFile("red_packet_json", "red_packet_full_decoded.json")
        }
    }


    @JavascriptInterface
    fun downloadRedPacketZip() {
        activity.runOnUiThread {
            activity.launchStreamExporter("red_packet_zip", "red_packet_complete_bundle.zip")
        }
    }

    @JavascriptInterface
    fun shareRedPacketZip() {
        activity.runOnUiThread {
            activity.shareStreamedFile("red_packet_zip", "red_packet_complete_bundle.zip")
        }
    }

}
