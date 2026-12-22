package com.research.redpacketstudio

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedWriter
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.nio.charset.StandardCharsets
import java.util.Locale

object AnalysisEngine {

    val lifecycleStages = listOf(
        "1. Announcement" to Regex("(?i)(announce|notice|broadcast|room[_\\s-]?notif|red[_\\s-]?packet[_\\s-]?rain|hong[_\\s-]?bao|upcoming)"),
        "2. Countdown" to Regex("(?i)(RED_PACKET_COUNTDOWN|countdown|count[_\\s-]?down|timer|remain|start[_\\s-]?in|prepare)"),
        "3. Activation" to Regex("(?i)(RED_PACKET_START|activate|started|rain[_\\s-]?start|spawn|drop[_\\s-]?start)"),
        "4. Availability" to Regex("(?i)(available|rain[_\\s-]?drop|packet[_\\s-]?list|active[_\\s-]?packet|spawned|red[_\\s-]?packet)"),
        "5. Claim-related activity" to Regex("(?i)(RED_PACKET_CLAIM|claim|grab|snatch|open[_\\s-]?packet|click[_\\s-]?packet|RED_PACKET_CLICK|GIFT_OR_MSG)"),
        "6. Server response" to Regex("(?i)(\"http_kind\":\"response\"|\"status\":200|claim[_\\s-]?resp|result[_\\s-]?code)"),
        "7. Result notification" to Regex("(?i)(RED_PACKET_SETTLEMENT|claim[_\\s-]?result|grab[_\\s-]?result|settled|winner|sold[_\\s-]?out|missed|gift[_\\s-]?result)"),
        "8. Reward notification" to Regex("(?i)(reward|prize|coin|diamond|gold|bonus|awarded|gift[_\\s-]?send|gift[_\\s-]?id)"),
        "9. Balance or leaderboard update" to Regex("(?i)(balance|wallet|leaderboard|rank|ranking|top[_\\s-]?winner|wealth)"),
        "10. Expiration" to Regex("(?i)(expire|expired|timeout|ended|finish|rain[_\\s-]?end)")
    )



    /**
     * Returns the COMPLETE Room-to-Red-Packet lifecycle (chronological ASC):
     * Every outbound request & inbound response with decoded header (header_decoded),
     * decoded body (body_decoded), parsed Red Packet insights, full all_participants array,
     * and raw_hex — while collapsing duplicate unchanged idle snapshots.
     */
    fun getRedPacketTabData(db: ResearchDb): JSONObject {
        val events = JSONArray()
        val settlements = JSONArray()
        val claims = JSONArray()
        val rows = db.queryToJsonArray(
            """
            SELECT id, packet_index, timestamp, direction, transport, app_protocol, src, dst,
                   service_id, command_id, event_id, seq_num, payload_size, compression,
                   decoded_json, raw_hex
            FROM packets
            WHERE app_protocol = 'KCP_MSG'
              AND (decoded_json LIKE '%"red_packet_settlement"%'
                OR decoded_json LIKE '%"red_packet_claim"%'
                OR decoded_json LIKE '%"red_packet_event"%')
            ORDER BY id ASC
            """.trimIndent()
        )
        var lastIdleSnapKey = ""
        var lastMicQueueKey = ""
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            val dj = try { JSONObject(row.optString("decoded_json", "{}")) } catch (_: Exception) { JSONObject() }
            val pktId = row.optLong("id", 0L)
            val ts = row.optString("timestamp", "")
            val dir = row.optString("direction", "")
            val svc = row.optString("service_id", "")
            val cmd = row.optString("command_id", "")
            val rpe = dj.optJSONObject("red_packet_event")
            val rpc = dj.optJSONObject("red_packet_claim")
            val rps = dj.optJSONObject("red_packet_settlement")
            val phase = when {
                rps != null -> "settlement"
                rpc != null -> "claim_submit"
                rpe != null -> rpe.optString("phase", "event")
                else -> "other"
            }

            if (phase == "snapshot_state" && cmd == "1" && rpe != null) {
                val key = "${rpe.optLong("room_id")}|${rpe.optString("uuid")}|${rpe.optBoolean("active")}|${rpe.optLong("pool_gold")}"
                if (key == lastIdleSnapKey) continue
                lastIdleSnapKey = key
            } else if (phase == "snapshot_active" || phase == "rain_start" || phase == "countdown") {
                lastIdleSnapKey = ""
            }
            if (phase == "mic_queue_resp" && rpe != null) {
                val qKey = "${rpe.optLong("room_id")}|${rpe.optJSONArray("queue_uids")?.toString() ?: ""}"
                if (qKey == lastMicQueueKey) continue
                lastMicQueueKey = qKey
            }

            val headerDecoded = dj.opt("header_tree") ?: dj.optJSONObject("header_summary") ?: JSONObject()
            val bodyDecoded = dj.opt("body_tree") ?: dj.opt("body") ?: JSONObject()

            events.put(JSONObject().apply {
                put("packet_id", pktId)
                put("packet_index", row.optInt("packet_index", 0))
                put("timestamp", ts)
                put("direction", dir)
                put("src", row.optString("src", ""))
                put("dst", row.optString("dst", ""))
                put("service_id", svc)
                put("command_id", cmd)
                put("conv", row.optString("event_id", ""))
                put("seq_num", row.optString("seq_num", ""))
                put("payload_size", row.optInt("payload_size", 0))
                put("compression", row.optString("compression", "none"))
                put("phase", phase)
                put("header_decoded", headerDecoded)
                put("body_decoded", bodyDecoded)
                if (rpe != null) put("red_packet_event", rpe)
                if (rpc != null) put("red_packet_claim", rpc)
                if (rps != null) put("red_packet_settlement", rps)
                put("raw_hex", row.optString("raw_hex", ""))
            })
            if (rps != null) {
                val copy = JSONObject(rps.toString())
                copy.put("packet_id", pktId)
                copy.put("timestamp", ts)
                settlements.put(copy)
            }
            if (rpc != null) {
                val copy = JSONObject(rpc.toString())
                copy.put("packet_id", pktId)
                copy.put("timestamp", ts)
                claims.put(copy)
            }
        }
        return JSONObject().apply {
            put("studio", "Red Packet Traffic Research Studio v3.5.0")
            put("mode", "red_packet_full_lifecycle_decoded")
            put("event_count", events.length())
            put("settlement_count", settlements.length())
            put("claim_count", claims.length())
            put("claims", claims)
            put("settlements", settlements)
            put("events", events)
        }
    }

    fun streamRedPacketZip(db: ResearchDb, out: OutputStream) {
        val tabData = getRedPacketTabData(db)
        val httpsBursts = db.queryToJsonArray(
            """
            SELECT id, timestamp, direction, transport, app_protocol, src, dst, payload_size
            FROM packets
            WHERE (dst LIKE '%weplayapp.com%' OR src LIKE '%weplayapp.com%')
              AND app_protocol IN ('TLS_SNI','TLS_ENCRYPTED','QUIC_UDP','TCP_CONNECT')
            ORDER BY id ASC
            LIMIT 2000
            """.trimIndent()
        )
        val zos = java.util.zip.ZipOutputStream(out)
        zos.use { z ->
            z.putNextEntry(java.util.zip.ZipEntry("red_packet_full_decoded.json"))
            z.write(tabData.toString(2).toByteArray(StandardCharsets.UTF_8))
            z.closeEntry()

            val csv = StringBuilder("settlement_index,room_id,player_index,uid,gold\n")
            val settles = tabData.optJSONArray("settlements") ?: JSONArray()
            for (si in 0 until settles.length()) {
                val s = settles.getJSONObject(si)
                val rid = s.optLong("room_id", 0L)
                val players = s.optJSONArray("all_participants") ?: JSONArray()
                for (pi in 0 until players.length()) {
                    val p = players.getJSONObject(pi)
                    csv.append("$si,$rid,${p.optInt("i")},${p.optLong("uid")},${p.optLong("gold")}\n")
                }
            }
            z.putNextEntry(java.util.zip.ZipEntry("red_packet_settlement_players.csv"))
            z.write(csv.toString().toByteArray(StandardCharsets.UTF_8))
            z.closeEntry()

            val hexTxt = StringBuilder()
            val evts = tabData.optJSONArray("events") ?: JSONArray()
            for (ei in 0 until evts.length()) {
                val ev = evts.getJSONObject(ei)
                hexTxt.append("#${ev.optLong("packet_id")} [${ev.optString("timestamp")}] ${ev.optString("direction")} ${ev.optString("phase")} SVC=${ev.optString("service_id")} CMD=${ev.optString("command_id")} comp=${ev.optString("compression")} len=${ev.optInt("payload_size")}\n")
                hexTxt.append(ev.optString("raw_hex", "")).append("\n\n")
            }
            z.putNextEntry(java.util.zip.ZipEntry("red_packet_raw_hex.txt"))
            z.write(hexTxt.toString().toByteArray(StandardCharsets.UTF_8))
            z.closeEntry()

            z.putNextEntry(java.util.zip.ZipEntry("https_timing_correlation.json"))
            z.write(httpsBursts.toString(2).toByteArray(StandardCharsets.UTF_8))
            z.closeEntry()
        }
    }

    fun streamRedPacketOnlyJson(db: ResearchDb, out: OutputStream) {
        val writer = BufferedWriter(OutputStreamWriter(out, StandardCharsets.UTF_8))
        writer.write(getRedPacketTabData(db).toString(2))
        writer.flush()
    }

    fun getRedPacketResults(db: ResearchDb): JSONObject {
        val settlements = JSONArray()
        val claims = JSONArray()
        val events = JSONArray()
        val rows = db.queryToJsonArray(
            """
            SELECT id, timestamp, direction, service_id, command_id, decoded_json
            FROM packets
            WHERE app_protocol = 'KCP_MSG'
              AND (decoded_json LIKE '%"red_packet_settlement"%'
                OR decoded_json LIKE '%"red_packet_claim"%'
                OR decoded_json LIKE '%"red_packet_event"%')
            ORDER BY id DESC
            LIMIT 100
            """.trimIndent()
        )
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            val dj = try { JSONObject(row.optString("decoded_json", "{}")) } catch (_: Exception) { continue }
            val ts = row.optString("timestamp", "")
            val pktId = row.optLong("id", 0L)
            dj.optJSONObject("red_packet_settlement")?.let { s ->
                val copy = JSONObject(s.toString())
                copy.put("packet_id", pktId)
                copy.put("timestamp", ts)
                settlements.put(copy)
            }
            dj.optJSONObject("red_packet_claim")?.let { c ->
                val copy = JSONObject(c.toString())
                copy.put("packet_id", pktId)
                copy.put("timestamp", ts)
                claims.put(copy)
            }
            dj.optJSONObject("red_packet_event")?.let { ev ->
                val phase = ev.optString("phase", "")
                if (phase == "countdown" || phase == "rain_start") {
                    val copy = JSONObject(ev.toString())
                    copy.put("packet_id", pktId)
                    copy.put("timestamp", ts)
                    events.put(copy)
                }
            }
        }
        return JSONObject().apply {
            put("settlements", settlements)
            put("claims", claims)
            put("events", events)
        }
    }

    fun getDashboardStats(db: ResearchDb): JSONObject {
        val counts = JSONObject()
        counts.put("sessions", db.queryToJsonArray("SELECT COUNT(*) AS c FROM sessions").getJSONObject(0).getInt("c"))
        counts.put("artifacts", db.queryToJsonArray("SELECT COUNT(*) AS c FROM artifacts").getJSONObject(0).getInt("c"))
        counts.put("packets", db.queryToJsonArray("SELECT COUNT(*) AS c FROM packets").getJSONObject(0).getInt("c"))
        counts.put("kcp_msgs", db.queryToJsonArray("SELECT COUNT(*) AS c FROM packets WHERE app_protocol IN ('KCP_MSG','KCP') AND payload_size > 24").getJSONObject(0).getInt("c"))
        counts.put("apk_entries", db.queryToJsonArray("SELECT COUNT(*) AS c FROM apk_entries").getJSONObject(0).getInt("c"))
        counts.put("catalogue", db.queryToJsonArray("SELECT COUNT(*) AS c FROM protocol_catalogue").getJSONObject(0).getInt("c"))
        counts.put("mappings", db.queryToJsonArray("SELECT COUNT(*) AS c FROM evidence_mappings").getJSONObject(0).getInt("c"))

        val byProto = db.queryToJsonArray(
            "SELECT transport, app_protocol, COUNT(*) AS cnt FROM packets GROUP BY transport, app_protocol ORDER BY cnt DESC"
        )
        val byCmd = db.queryToJsonArray(
            "SELECT direction, service_id, command_id, COUNT(*) AS cnt, MIN(payload_size) AS min_b, MAX(payload_size) AS max_b FROM packets WHERE app_protocol = 'KCP_MSG' GROUP BY direction, service_id, command_id ORDER BY cnt DESC LIMIT 40"
        )
        val topHosts = db.queryToJsonArray(
            "SELECT dst, COUNT(*) AS cnt FROM packets WHERE direction = 'outbound' AND dst != '' GROUP BY dst ORDER BY cnt DESC LIMIT 30"
        )
        val byPort = db.queryToJsonArray(
            """
            SELECT transport, app_protocol,
                   CASE WHEN direction='outbound' THEN dst ELSE src END AS remote_endpoint,
                   COUNT(*) AS pkts,
                   SUM(payload_size) AS total_bytes
            FROM packets
            WHERE direction IN ('outbound','inbound')
            GROUP BY transport, app_protocol, remote_endpoint
            ORDER BY pkts DESC
            LIMIT 60
            """.trimIndent()
        )
        val liveState = JSONObject().apply {
            put("running", TrafficCaptureVpnService.isRunning.get())
            put("target", TrafficCaptureVpnService.currentTargetPkg)
            put("session", TrafficCaptureVpnService.currentSessionName)
            put("live_packets", TrafficCaptureVpnService.livePacketCounter.get())
            put("kcp_decoded", TrafficCaptureVpnService.kcpDecodedCounter.get())
            put("dropped", TrafficCaptureVpnService.droppedCounter.get())
            put("markers", TrafficCaptureVpnService.markerCounter.get())
            put("tcp_flows", TrafficCaptureVpnService.activeTcpFlows.get())
            put("udp_flows", TrafficCaptureVpnService.activeUdpFlows.get())
            put("pcap_ready", TrafficCaptureVpnService.currentPcapPath.isNotEmpty())
            put("note", TrafficCaptureVpnService.lastStatusNote)
        }
        return JSONObject().apply {
            put("counts", counts)
            put("by_protocol", byProto)
            put("by_kcp_cmd", byCmd)
            put("top_hosts", topHosts)
            put("by_port", byPort)
            put("red_packet_results", getRedPacketResults(db))
            put("live", liveState)
            put("sessions", db.queryToJsonArray("SELECT * FROM sessions ORDER BY id DESC"))
        }
    }

    fun buildTimeline(db: ResearchDb, sessionId: Long?): JSONArray {
        val sql = if (sessionId != null && sessionId > 0) {
            "SELECT * FROM packets WHERE session_id = ? AND app_protocol NOT IN ('DNS','TLS_ENCRYPTED','QUIC_UDP') ORDER BY id ASC LIMIT 5000"
        } else {
            "SELECT * FROM packets WHERE app_protocol NOT IN ('DNS','TLS_ENCRYPTED','QUIC_UDP') ORDER BY id ASC LIMIT 5000"
        }
        val args = if (sessionId != null && sessionId > 0) arrayOf(sessionId.toString()) else emptyArray()
        val pkts = db.queryToJsonArray(sql, args)
        val manualMaps = db.queryToJsonArray("SELECT * FROM evidence_mappings WHERE lifecycle_stage != ''")

        val timeline = JSONArray()
        for ((stageName, regex) in lifecycleStages) {
            val matches = JSONArray()
            for (i in 0 until pkts.length()) {
                val p = pkts.getJSONObject(i)
                val proto = p.optString("app_protocol", "")
                // Skip empty 24B KCP ACKs
                if (proto == "KCP" && p.optInt("payload_size", 0) <= 24) continue
                val hay = p.optString("searchable_text", "")
                if (regex.containsMatchIn(hay)) {
                    var note = "Matched decoded packet payload"
                    var conf = if (proto == "USER_MARKER") "observed" else "correlated"
                    if (stageName.startsWith("6.") && hay.contains("200")) {
                        note = "HTTP/200 observed; does NOT prove claim success without result/reward evidence"
                        conf = "observed"
                    }
                    matches.put(JSONObject().apply {
                        put("packet_id", p.optLong("id"))
                        put("packet_index", p.optInt("packet_index"))
                        put("timestamp", p.optString("timestamp"))
                        put("transport", p.optString("transport"))
                        put("app_protocol", proto)
                        put("service_id", p.optString("service_id"))
                        put("command_id", p.optString("command_id"))
                        put("event_id", p.optString("event_id"))
                        put("src", p.optString("src"))
                        put("dst", p.optString("dst"))
                        put("confidence", conf)
                        put("note", note)
                        put("preview", hay.take(240))
                    })
                    if (matches.length() >= 40) break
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
        val pktsA = db.queryToJsonArray("SELECT * FROM packets WHERE session_id = ? ORDER BY id ASC", arrayOf(sessionA.toString()))
        val pktsB = db.queryToJsonArray("SELECT * FROM packets WHERE session_id = ? ORDER BY id ASC", arrayOf(sessionB.toString()))

        fun sig(p: JSONObject): String =
            "${p.optString("direction")}|${p.optString("app_protocol")}|svc=${p.optString("service_id")}|cmd=${p.optString("command_id")}|evt=${p.optString("event_id")}"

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

    /**
     * Streams ALL captured packets as NDJSON (.jsonl) directly to disk with zero row cutoff and low RAM usage.
     */
    fun streamAllPacketsJsonl(db: ResearchDb, out: OutputStream) {
        val writer = BufferedWriter(OutputStreamWriter(out, StandardCharsets.UTF_8))
        val header = JSONObject().put("studio", "Red Packet Traffic Studio v3").put("stats", getDashboardStats(db))
        writer.write(header.toString())
        writer.newLine()
        db.readableDatabase.rawQuery(
            "SELECT id,artifact_id,session_id,packet_index,timestamp,direction,transport,app_protocol,src,dst,service_id,command_id,event_id,seq_num,payload_size,decoder_status,decoded_json,raw_hex FROM packets ORDER BY id ASC",
            emptyArray()
        ).use { c ->
            val cols = c.columnNames
            while (c.moveToNext()) {
                val o = JSONObject()
                for (i in cols.indices) {
                    when (c.getType(i)) {
                        android.database.Cursor.FIELD_TYPE_INTEGER -> o.put(cols[i], c.getLong(i))
                        android.database.Cursor.FIELD_TYPE_FLOAT -> o.put(cols[i], c.getDouble(i))
                        android.database.Cursor.FIELD_TYPE_STRING -> o.put(cols[i], c.getString(i))
                    }
                }
                writer.write(o.toString())
                writer.newLine()
            }
        }
        writer.flush()
    }

    /**
     * Exports ALL decoded KCP messages, click markers, HTTP/WS, DNS, TLS SNI, and per-second TLS bursts
     * as a compact, upload-ready JSON file (no dropped KCP messages!).
     */
    fun streamDecodedCaptureJson(db: ResearchDb, out: OutputStream) {
        val writer = BufferedWriter(OutputStreamWriter(out, StandardCharsets.UTF_8))
        val stats = getDashboardStats(db)
        val timeline = buildTimeline(db, null)
        writer.write("{\n")
        writer.write("\"studio\": \"Red Packet Traffic Research Studio v3.5.0\",\n")
        writer.write("\"export_mode\": \"all_ports_sequence_and_decoded_payloads\",\n")
        writer.write("\"stats\": ${stats},\n")
        writer.write("\"timeline\": ${timeline},\n")

        // 1. Complete chronological sequence across EVERY TCP & UDP port + click markers
        writer.write("\"all_ports_sequence\": [\n")
        var firstSeq = true
        db.readableDatabase.rawQuery(
            """
            SELECT id,packet_index,timestamp,direction,transport,app_protocol,src,dst,
                   service_id,command_id,event_id,seq_num,payload_size,decoder_status
            FROM packets
            ORDER BY id ASC
            """.trimIndent(),
            emptyArray()
        ).use { c ->
            val cols = c.columnNames
            while (c.moveToNext()) {
                val o = JSONObject()
                for (i in cols.indices) {
                    when (c.getType(i)) {
                        android.database.Cursor.FIELD_TYPE_INTEGER -> o.put(cols[i], c.getLong(i))
                        android.database.Cursor.FIELD_TYPE_FLOAT -> o.put(cols[i], c.getDouble(i))
                        android.database.Cursor.FIELD_TYPE_STRING -> o.put(cols[i], c.getString(i))
                    }
                }
                if (!firstSeq) writer.write(",\n")
                firstSeq = false
                writer.write(o.toString())
            }
        }
        writer.write("\n],\n")

        // 2. Full decoded payloads + raw hex for EVERY non-encrypted packet on ANY port (no port hardcoding)
        writer.write("\"decoded_messages\": [\n")
        var firstMsg = true
        db.readableDatabase.rawQuery(
            """
            SELECT id,packet_index,timestamp,direction,transport,app_protocol,src,dst,
                   service_id,command_id,event_id,seq_num,payload_size,decoder_status,decoded_json,raw_hex
            FROM packets
            WHERE app_protocol NOT IN ('TLS_ENCRYPTED','QUIC_UDP','TCP_CONNECT')
              AND NOT (app_protocol = 'KCP' AND payload_size <= 24)
              AND NOT ((src LIKE '%:443%' OR dst LIKE '%:443%' OR src LIKE '%:853%' OR dst LIKE '%:853%') AND app_protocol IN ('TCP','UDP','TCP_PROTOBUF','UDP_PROTOBUF','UDP_FRAMED_PROTOBUF'))
            ORDER BY id ASC
            """.trimIndent(),
            emptyArray()
        ).use { c ->
            val cols = c.columnNames
            while (c.moveToNext()) {
                val o = JSONObject()
                for (i in cols.indices) {
                    when (c.getType(i)) {
                        android.database.Cursor.FIELD_TYPE_INTEGER -> o.put(cols[i], c.getLong(i))
                        android.database.Cursor.FIELD_TYPE_FLOAT -> o.put(cols[i], c.getDouble(i))
                        android.database.Cursor.FIELD_TYPE_STRING -> o.put(cols[i], c.getString(i))
                    }
                }
                if (!firstMsg) writer.write(",\n")
                firstMsg = false
                writer.write(o.toString())
            }
        }
        writer.write("\n]\n}\n")
        writer.flush()
    }

    fun exportReport(db: ResearchDb, format: String): String {
        val stats = getDashboardStats(db)
        val artifacts = db.queryToJsonArray("SELECT * FROM artifacts ORDER BY id ASC")
        val timeline = buildTimeline(db, null)
        val catalogue = db.queryToJsonArray("SELECT * FROM protocol_catalogue ORDER BY id ASC")
        val mappings = db.queryToJsonArray("SELECT * FROM evidence_mappings ORDER BY id ASC")
        val packets = db.queryToJsonArray("SELECT id,artifact_id,session_id,packet_index,timestamp,direction,transport,app_protocol,src,dst,service_id,command_id,event_id,seq_num,payload_size,decoder_status,compression FROM packets ORDER BY id ASC LIMIT 3000")

        return when (format.lowercase(Locale.US)) {
            "kcp_payloads", "decoded_capture" -> {
                val baos = java.io.ByteArrayOutputStream()
                streamDecodedCaptureJson(db, baos)
                baos.toString("UTF-8")
            }

            "json" -> {
                val decodedSample = db.queryToJsonArray(
                    "SELECT id,packet_index,timestamp,direction,transport,app_protocol,src,dst,service_id,command_id,event_id,seq_num,payload_size,decoded_json,raw_hex FROM packets WHERE app_protocol IN ('KCP_MSG','USER_MARKER','HTTP','HTTP_JSON','WEBSOCKET','DNS','TLS_SNI') OR (app_protocol = 'KCP' AND payload_size > 24) ORDER BY id ASC LIMIT 1000"
                )
                JSONObject().apply {
                    put("studio", "Red Packet Traffic Research Studio v3")
                    put("stats", stats)
                    put("artifacts", artifacts)
                    put("timeline", timeline)
                    put("catalogue", catalogue)
                    put("mappings", mappings)
                    put("decoded_payloads", decodedSample)
                    put("packets_index", packets)
                }.toString(2)
            }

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
