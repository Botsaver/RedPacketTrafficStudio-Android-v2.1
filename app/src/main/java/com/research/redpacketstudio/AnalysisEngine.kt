package com.research.redpacketstudio

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

object AnalysisEngine {

    val lifecycleStages = listOf(
        "1. Announcement" to Regex("(?i)(announce|notice|broadcast|room[_\\s-]?notif|red[_\\s-]?packet[_\\s-]?rain|upcoming)"),
        "2. Countdown" to Regex("(?i)(countdown|count[_\\s-]?down|timer|remain|start[_\\s-]?in|prepare)"),
        "3. Activation" to Regex("(?i)(activate|started|rain[_\\s-]?start|open|begin|spawn)"),
        "4. Availability" to Regex("(?i)(available|drop|rain[_\\s-]?drop|packet[_\\s-]?list|active[_\\s-]?packet|spawned)"),
        "5. Claim-related activity" to Regex("(?i)(claim|grab|snatch|open[_\\s-]?packet|click[_\\s-]?packet|take)"),
        "6. Server response" to Regex("(?i)(http_kind\":\"response|\"status\":200|resp|ack|result_code)"),
        "7. Result notification" to Regex("(?i)(claim[_\\s-]?result|grab[_\\s-]?result|settled|winner|empty|sold[_\\s-]?out|missed)"),
        "8. Reward notification" to Regex("(?i)(reward|prize|coin|diamond|gold|bonus|awarded|amount)"),
        "9. Balance or leaderboard update" to Regex("(?i)(balance|wallet|leaderboard|rank|ranking|top[_\\s-]?winner|score)"),
        "10. Expiration" to Regex("(?i)(expire|expired|timeout|ended|finish|closed|rain[_\\s-]?end)")
    )

    fun getDashboardStats(db: ResearchDb): JSONObject {
        val counts = JSONObject()
        counts.put("sessions", db.queryToJsonArray("SELECT COUNT(*) AS c FROM sessions").getJSONObject(0).getInt("c"))
        counts.put("artifacts", db.queryToJsonArray("SELECT COUNT(*) AS c FROM artifacts").getJSONObject(0).getInt("c"))
        counts.put("packets", db.queryToJsonArray("SELECT COUNT(*) AS c FROM packets").getJSONObject(0).getInt("c"))
        counts.put("apk_entries", db.queryToJsonArray("SELECT COUNT(*) AS c FROM apk_entries").getJSONObject(0).getInt("c"))
        counts.put("catalogue", db.queryToJsonArray("SELECT COUNT(*) AS c FROM protocol_catalogue").getJSONObject(0).getInt("c"))
        counts.put("mappings", db.queryToJsonArray("SELECT COUNT(*) AS c FROM evidence_mappings").getJSONObject(0).getInt("c"))

        val byProto = db.queryToJsonArray(
            "SELECT transport, app_protocol, COUNT(*) AS cnt FROM packets GROUP BY transport, app_protocol ORDER BY cnt DESC"
        )
        val topHosts = db.queryToJsonArray(
            "SELECT dst, COUNT(*) AS cnt FROM packets WHERE direction = 'outbound' AND dst != '' GROUP BY dst ORDER BY cnt DESC LIMIT 20"
        )
        val liveState = JSONObject().apply {
            put("running", TrafficCaptureVpnService.isRunning.get())
            put("target", TrafficCaptureVpnService.currentTargetPkg)
            put("session", TrafficCaptureVpnService.currentSessionName)
            put("live_packets", TrafficCaptureVpnService.livePacketCounter.get())
            put("tcp_flows", TrafficCaptureVpnService.activeTcpFlows.get())
            put("udp_flows", TrafficCaptureVpnService.activeUdpFlows.get())
            put("pcap_ready", TrafficCaptureVpnService.currentPcapPath.isNotEmpty())
            put("note", TrafficCaptureVpnService.lastStatusNote)
        }
        return JSONObject().apply {
            put("counts", counts)
            put("by_protocol", byProto)
            put("top_hosts", topHosts)
            put("live", liveState)
            put("sessions", db.queryToJsonArray("SELECT * FROM sessions ORDER BY id DESC"))
        }
    }

    fun buildTimeline(db: ResearchDb, sessionId: Long?): JSONArray {
        val sql = if (sessionId != null && sessionId > 0) {
            "SELECT * FROM packets WHERE session_id = ? ORDER BY packet_index ASC LIMIT 2000"
        } else {
            "SELECT * FROM packets ORDER BY id ASC LIMIT 2000"
        }
        val args = if (sessionId != null && sessionId > 0) arrayOf(sessionId.toString()) else emptyArray()
        val pkts = db.queryToJsonArray(sql, args)
        val manualMaps = db.queryToJsonArray("SELECT * FROM evidence_mappings WHERE lifecycle_stage != ''")

        val timeline = JSONArray()
        for ((stageName, regex) in lifecycleStages) {
            val matches = JSONArray()
            for (i in 0 until pkts.length()) {
                val p = pkts.getJSONObject(i)
                val hay = p.optString("searchable_text", "")
                if (regex.containsMatchIn(hay)) {
                    var note = "Keyword match in packet payload/metadata"
                    var conf = "correlated"
                    if (stageName.startsWith("6.") && hay.contains("200")) {
                        note = "Transport/HTTP OK observed; does NOT prove claim success without result/reward evidence"
                        conf = "observed"
                    }
                    matches.put(JSONObject().apply {
                        put("packet_id", p.optLong("id"))
                        put("packet_index", p.optInt("packet_index"))
                        put("timestamp", p.optString("timestamp"))
                        put("transport", p.optString("transport"))
                        put("app_protocol", p.optString("app_protocol"))
                        put("service_id", p.optString("service_id"))
                        put("command_id", p.optString("command_id"))
                        put("event_id", p.optString("event_id"))
                        put("src", p.optString("src"))
                        put("dst", p.optString("dst"))
                        put("confidence", conf)
                        put("note", note)
                        put("preview", hay.take(240))
                    })
                    if (matches.length() >= 30) break
                }
            }
            val manualArr = JSONArray()
            for (m in 0 until manualMaps.length()) {
                val mo = manualMaps.getJSONObject(m)
                if (mo.optString("lifecycle_stage") == stageName) manualArr.put(mo)
            }

            val stageStatus = when {
                manualArr.length() > 0 -> "observed"
                matches.length() > 0 -> "correlated"
                else -> "not_present"
            }

            timeline.put(JSONObject().apply {
                put("stage", stageName)
                put("status", stageStatus)
                put("evidence_count", matches.length() + manualArr.length())
                put("packets", matches)
                put("manual_mappings", manualArr)
            })
        }
        return timeline
    }

    fun compareSessions(db: ResearchDb, sessionA: Long, sessionB: Long): JSONObject {
        val pktsA = db.queryToJsonArray("SELECT * FROM packets WHERE session_id = ? ORDER BY packet_index ASC", arrayOf(sessionA.toString()))
        val pktsB = db.queryToJsonArray("SELECT * FROM packets WHERE session_id = ? ORDER BY packet_index ASC", arrayOf(sessionB.toString()))

        fun sig(p: JSONObject): String =
            "${p.optString("transport")}|${p.optString("app_protocol")}|svc=${p.optString("service_id")}|cmd=${p.optString("command_id")}|evt=${p.optString("event_id")}"

        val countA = mutableMapOf<String, Int>()
        val countB = mutableMapOf<String, Int>()
        for (i in 0 until pktsA.length()) {
            val s = sig(pktsA.getJSONObject(i))
            countA[s] = (countA[s] ?: 0) + 1
        }
        for (i in 0 until pktsB.length()) {
            val s = sig(pktsB.getJSONObject(i))
            countB[s] = (countB[s] ?: 0) + 1
        }

        val allKeys = (countA.keys + countB.keys).sorted()
        val patternDiff = JSONArray()
        for (k in allKeys) {
            val ca = countA[k] ?: 0
            val cb = countB[k] ?: 0
            patternDiff.put(JSONObject().apply {
                put("signature", k)
                put("count_a", ca)
                put("count_b", cb)
                put("delta", cb - ca)
                put("status", when {
                    ca == cb -> "repeated_same"
                    ca == 0 -> "only_in_b"
                    cb == 0 -> "only_in_a"
                    else -> "frequency_changed"
                })
            })
        }

        val tlA = buildTimeline(db, sessionA)
        val tlB = buildTimeline(db, sessionB)
        val stageDiff = JSONArray()
        for (i in 0 until tlA.length()) {
            val sa = tlA.getJSONObject(i)
            val sb = tlB.getJSONObject(i)
            stageDiff.put(JSONObject().apply {
                put("stage", sa.optString("stage"))
                put("session_a_status", sa.optString("status"))
                put("session_a_count", sa.optInt("evidence_count"))
                put("session_b_status", sb.optString("status"))
                put("session_b_count", sb.optInt("evidence_count"))
            })
        }

        return JSONObject().apply {
            put("session_a_packets", pktsA.length())
            put("session_b_packets", pktsB.length())
            put("pattern_diff", patternDiff)
            put("stage_diff", stageDiff)
        }
    }

    fun exportReport(db: ResearchDb, format: String): String {
        val stats = getDashboardStats(db)
        val artifacts = db.queryToJsonArray("SELECT * FROM artifacts ORDER BY id ASC")
        val timeline = buildTimeline(db, null)
        val catalogue = db.queryToJsonArray("SELECT * FROM protocol_catalogue ORDER BY id ASC")
        val mappings = db.queryToJsonArray("SELECT * FROM evidence_mappings ORDER BY id ASC")
        val packets = db.queryToJsonArray("SELECT id,artifact_id,session_id,packet_index,timestamp,direction,transport,app_protocol,src,dst,service_id,command_id,event_id,seq_num,payload_size,decoder_status,compression FROM packets ORDER BY id ASC LIMIT 3000")

        return when (format.lowercase(Locale.US)) {
            "json" -> JSONObject().apply {
                put("studio", "Red Packet Traffic Research Studio")
                put("stats", stats)
                put("artifacts", artifacts)
                put("timeline", timeline)
                put("catalogue", catalogue)
                put("mappings", mappings)
                put("packets_index", packets)
            }.toString(2)

            "csv" -> {
                val sb = StringBuilder()
                sb.append("id,artifact_id,session_id,packet_index,timestamp,direction,transport,app_protocol,src,dst,service_id,command_id,event_id,seq_num,payload_size,decoder_status,compression\n")
                val cols = listOf("id","artifact_id","session_id","packet_index","timestamp","direction","transport","app_protocol","src","dst","service_id","command_id","event_id","seq_num","payload_size","decoder_status","compression")
                for (i in 0 until packets.length()) {
                    val p = packets.getJSONObject(i)
                    sb.append(cols.joinToString(",") { c ->
                        val v = p.optString(c, "").replace("\"", "\"\"")
                        "\"$v\""
                    }).append("\n")
                }
                sb.toString()
            }

            "html" -> {
                val sb = StringBuilder()
                sb.append("<!doctype html><html><head><meta charset='utf-8'><title>Red Packet Traffic Report</title>")
                sb.append("<style>body{font-family:sans-serif;background:#0b0f17;color:#e2e8f0;padding:24px;}table{border-collapse:collapse;width:100%;margin:16px 0;}th,td{border:1px solid #334155;padding:8px;font-size:13px;text-align:left;}th{background:#1e293b;}</style></head><body>")
                sb.append("<h1>Red Packet Traffic Research Report</h1>")
                sb.append("<h2>Artifacts (${artifacts.length()})</h2><table><tr><th>ID</th><th>File</th><th>Type</th><th>Status</th></tr>")
                for (i in 0 until artifacts.length()) {
                    val a = artifacts.getJSONObject(i)
                    sb.append("<tr><td>${a.optLong("id")}</td><td>${a.optString("file_name")}</td><td>${a.optString("artifact_type")}</td><td>${a.optString("status")}</td></tr>")
                }
                sb.append("</table><h2>Lifecycle Timeline</h2><table><tr><th>Stage</th><th>Status</th><th>Count</th><th>Packet IDs</th></tr>")
                for (i in 0 until timeline.length()) {
                    val t = timeline.getJSONObject(i)
                    val ps = t.getJSONArray("packets")
                    val ids = (0 until ps.length()).joinToString(", ") { "#${ps.getJSONObject(it).optLong("packet_id")}" }
                    sb.append("<tr><td>${t.optString("stage")}</td><td>${t.optString("status")}</td><td>${t.optInt("evidence_count")}</td><td>${ids.ifEmpty { "Not present" }}</td></tr>")
                }
                sb.append("</table></body></html>")
                sb.toString()
            }

            else -> {
                val sb = StringBuilder()
                sb.append("# Red Packet Traffic Research Report\n\n")
                sb.append("## 1. Artifacts\n\n| ID | File | Type | Status |\n|---|---|---|---|\n")
                for (i in 0 until artifacts.length()) {
                    val a = artifacts.getJSONObject(i)
                    sb.append("| ${a.optLong("id")} | ${a.optString("file_name")} | ${a.optString("artifact_type")} | ${a.optString("status")} |\n")
                }
                sb.append("\n## 2. Red Packet Lifecycle Timeline\n\n| Stage | Status | Count | Packets |\n|---|---|---|---|\n")
                for (i in 0 until timeline.length()) {
                    val t = timeline.getJSONObject(i)
                    val ps = t.getJSONArray("packets")
                    val ids = (0 until ps.length()).joinToString("; ") { "#${ps.getJSONObject(it).optLong("packet_id")} (${ps.getJSONObject(it).optString("app_protocol")})" }
                    sb.append("| ${t.optString("stage")} | **${t.optString("status")}** | ${t.optInt("evidence_count")} | ${ids.ifEmpty { "Not present" }} |\n")
                }
                sb.append("\n## 3. Manual Evidence Mappings\n\n")
                for (i in 0 until mappings.length()) {
                    val m = mappings.getJSONObject(i)
                    sb.append("- [${m.optString("confidence")}] ${m.optString("source_id")} -> ${m.optString("target_id")} (${m.optString("lifecycle_stage")}) | ${m.optString("notes")}\n")
                }
                sb.toString()
            }
        }
    }
}
