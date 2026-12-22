package com.research.redpacketstudio

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.Inflater

data class KcpSegment(
    val conv: String,
    val cmd: Int,
    val frg: Int,
    val wnd: Int,
    val ts: Long,
    val sn: Long,
    val una: Long,
    val data: ByteArray
)

data class DecodedKcpMessage(
    val conv: String,
    val snList: String,
    val frameLen: Int,
    val hdrLen: Int,
    val bodyLen: Int,
    val serviceId: String,
    val commandId: String,
    val seqNum: String,
    val compression: String,
    val extractedStrings: JSONArray,
    val decodedJson: JSONObject,
    val rawBytes: ByteArray
)

class KcpReassembler {

    private val streamBuffers = ConcurrentHashMap<String, StreamState>()

    private class StreamState {
        var initialized = false
        var nextExpectedSn = 0L
        val pendingSegs = TreeMap<Long, ByteArray>()
        val seenSns = LinkedHashSet<Long>()
        var streamBuf = ByteArray(0)
        val activeSns = mutableListOf<Long>()
    }

    private data class RawPbField(
        val fieldNum: Int,
        val wireType: Int,
        val varintVal: Long = 0L,
        val bytesVal: ByteArray = ByteArray(0)
    )

    companion object {
        private fun u16le(b: ByteArray, o: Int): Int =
            (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)

        private fun u32le(b: ByteArray, o: Int): Long =
            (b[o].toLong() and 0xFF) or ((b[o + 1].toLong() and 0xFF) shl 8) or
                ((b[o + 2].toLong() and 0xFF) shl 16) or ((b[o + 3].toLong() and 0xFF) shl 24)

        /**
         * Parses ALL concatenated KCP segments packed inside a single UDP datagram.
         */
        fun parseAllKcpSegments(udpPayload: ByteArray): List<KcpSegment> {
            val out = mutableListOf<KcpSegment>()
            var off = 0
            while (off + 24 <= udpPayload.size) {
                val convVal = u32le(udpPayload, off)
                val cmd = udpPayload[off + 4].toInt() and 0xFF
                val frg = udpPayload[off + 5].toInt() and 0xFF
                val wnd = u16le(udpPayload, off + 6)
                val ts = u32le(udpPayload, off + 8)
                val sn = u32le(udpPayload, off + 12)
                val una = u32le(udpPayload, off + 16)
                val length = u32le(udpPayload, off + 20).toInt()
                if (cmd !in 81..84 || length < 0 || off + 24 + length > udpPayload.size) {
                    break
                }
                val convHex = "0x${convVal.toString(16).uppercase(Locale.US).padStart(8, '0')}"
                val body = if (length > 0) udpPayload.copyOfRange(off + 24, off + 24 + length) else ByteArray(0)
                out.add(KcpSegment(convHex, cmd, frg, wnd, ts, sn, una, body))
                off += 24 + length
            }
            return out
        }

        /**
         * Decompresses RFC 1951 raw DEFLATE (header.f16 == 4) with a safe upper bound.
         */
        fun decompressRawDeflate(input: ByteArray, maxOutputBytes: Int = 524_288): ByteArray? {
            if (input.isEmpty()) return null
            val inflater = Inflater(true)
            return try {
                inflater.setInput(input)
                val baos = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                while (!inflater.finished()) {
                    val count = inflater.inflate(buf)
                    if (count <= 0) {
                        if (inflater.needsInput() || inflater.needsDictionary()) break
                        break
                    }
                    baos.write(buf, 0, count)
                    if (baos.size() > maxOutputBytes) return null
                }
                val out = baos.toByteArray()
                if (out.isNotEmpty()) out else null
            } catch (_: Exception) {
                null
            } finally {
                inflater.end()
            }
        }

        private fun readVarintFast(buf: ByteArray, start: Int): Pair<Long, Int>? {
            var res = 0L
            var shift = 0
            var pos = start
            while (pos < buf.size && shift < 64) {
                val b = buf[pos++].toInt() and 0xFF
                res = res or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return Pair(res, pos)
                shift += 7
            }
            return null
        }

        fun decodePackedVarints(buf: ByteArray): List<Long> {
            val out = mutableListOf<Long>()
            var pos = 0
            while (pos < buf.size) {
                val pair = readVarintFast(buf, pos) ?: break
                out.add(pair.first)
                pos = pair.second
            }
            return out
        }

        private fun parseFlatPb(buf: ByteArray): List<RawPbField>? {
            val out = mutableListOf<RawPbField>()
            var pos = 0
            while (pos < buf.size) {
                val tagPair = readVarintFast(buf, pos) ?: return null
                val tag = tagPair.first
                pos = tagPair.second
                val fn = (tag ushr 3).toInt()
                val wt = (tag and 7L).toInt()
                if (fn <= 0 || fn > 536_870_911) return null
                when (wt) {
                    0 -> {
                        val vp = readVarintFast(buf, pos) ?: return null
                        pos = vp.second
                        out.add(RawPbField(fn, 0, varintVal = vp.first))
                    }
                    1 -> {
                        if (pos + 8 > buf.size) return null
                        pos += 8
                        out.add(RawPbField(fn, 1))
                    }
                    2 -> {
                        val lp = readVarintFast(buf, pos) ?: return null
                        val ln = lp.first.toInt()
                        pos = lp.second
                        if (ln < 0 || pos + ln > buf.size) return null
                        val chunk = buf.copyOfRange(pos, pos + ln)
                        pos += ln
                        out.add(RawPbField(fn, 2, bytesVal = chunk))
                    }
                    5 -> {
                        if (pos + 4 > buf.size) return null
                        pos += 4
                        out.add(RawPbField(fn, 5))
                    }
                    else -> return null
                }
            }
            return out
        }

        private fun utf8OrEmpty(b: ByteArray): String {
            return try {
                String(b, StandardCharsets.UTF_8)
            } catch (_: Exception) {
                ""
            }
        }

        private fun collectUtf8Strings(node: Any?, out: MutableList<String>) {
            if (out.size >= 40) return
            when (node) {
                is JSONArray -> {
                    for (i in 0 until node.length()) collectUtf8Strings(node.opt(i), out)
                }
                is JSONObject -> {
                    if (node.has("utf8")) {
                        val s = node.optString("utf8", "")
                        if (s.isNotBlank()) out.add(s.take(180))
                    }
                    if (node.has("nested_message")) collectUtf8Strings(node.opt("nested_message"), out)
                    if (node.has("fields")) collectUtf8Strings(node.opt("fields"), out)
                    if (node.has("protobuf")) collectUtf8Strings(node.opt("protobuf"), out)
                }
            }
        }


        private fun tryDecodePackedVarintsStrict(b: ByteArray): JSONArray? {
            if (b.size < 2 || b.size > 4096) return null
            val out = JSONArray()
            var pos = 0
            while (pos < b.size) {
                val pair = readVarintFast(b, pos) ?: return null
                if (pair.first < 0L) return null
                out.put(pair.first)
                pos = pair.second
            }
            return if (pos == b.size && out.length() >= 2) out else null
        }

        private fun buildReadableTree(buf: ByteArray, depth: Int = 0): Any {
            if (depth > 6 || buf.isEmpty()) return JSONObject()
            val fields = parseFlatPb(buf) ?: return Redactor.bytesToHex(buf, 1024)
            if (fields.isEmpty()) return JSONObject()
            val obj = JSONObject()
            for (f in fields) {
                val key = "f${f.fieldNum}"
                val value: Any = when (f.wireType) {
                    0 -> f.varintVal
                    1, 5 -> "<fixed:${f.wireType}>"
                    2 -> {
                        val b = f.bytesVal
                        if (b.isEmpty()) {
                            ""
                        } else {
                            val asStr = utf8OrEmpty(b)
                            val isPrintable = asStr.isNotEmpty() && asStr.all { ch -> ch.code >= 32 || ch == '\n' || ch == '\r' || ch == '\t' }
                            if (isPrintable) {
                                asStr
                            } else {
                                val sub = parseFlatPb(b)
                                if (sub != null && sub.isNotEmpty() && b.size >= 2) {
                                    buildReadableTree(b, depth + 1)
                                } else {
                                    val packed = tryDecodePackedVarintsStrict(b)
                                    if (packed != null) {
                                        JSONObject().apply {
                                            put("packed_varints", packed)
                                            put("count", packed.length())
                                            put("hex", Redactor.bytesToHex(b, 512))
                                        }
                                    } else {
                                        "0x" + Redactor.bytesToHex(b, 512)
                                    }
                                }
                            }
                        }
                    }
                    else -> ""
                }
                if (obj.has(key)) {
                    val existing = obj.get(key)
                    if (existing is JSONArray) {
                        existing.put(value)
                    } else {
                        obj.put(key, JSONArray().put(existing).put(value))
                    }
                } else {
                    obj.put(key, value)
                }
            }
            return obj
        }

        private fun extractHeaderSummary(hdrPb: JSONObject): JSONObject {
            val summary = JSONObject()
            val fields = hdrPb.optJSONArray("fields") ?: return summary
            for (i in 0 until fields.length()) {
                val f = fields.optJSONObject(i) ?: continue
                val num = f.optInt("field", 0)
                if (num <= 0) continue
                when {
                    f.has("value") -> summary.put("f$num", f.optLong("value"))
                    f.has("utf8") -> summary.put("f$num", f.optString("utf8"))
                }
            }
            return summary
        }

        private fun extractRedPacketInsights(
            direction: String,
            svc: String,
            cmd: String,
            hdrSummary: JSONObject,
            effectiveBody: ByteArray,
            decJson: JSONObject,
            strsOut: MutableList<String>
        ): Boolean {
            val myUid = hdrSummary.optLong("f1", 0L)
            val roomId = hdrSummary.optLong("f14", 0L)
            val topFields = if (effectiveBody.isEmpty()) emptyList() else (parseFlatPb(effectiveBody) ?: return false)

            // 0. Full Room-to-Red-Packet Request & Response Lifecycle (both outbound requests and inbound responses)
            if (svc == "16" && cmd == "14") {
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", if (direction == "outbound") "room_lookup_req" else "room_lookup_resp")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                })
                strsOut.add("ROOM_LOOKUP_$direction")
                return false
            }
            if (direction == "outbound" && svc == "2" && cmd == "4") {
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", "room_join_req")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                })
                strsOut.add("ROOM_JOIN_REQ room=$roomId")
                return false
            }
            if (direction == "outbound" && svc == "2" && cmd == "1") {
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", "snapshot_poll_req")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                })
                return false
            }
            if (svc == "2" && cmd == "8") {
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", if (direction == "outbound") "room_chat_req" else "room_chat_resp")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                })
                strsOut.add("ROOM_CHAT_$direction")
                return false
            }
            if (svc == "2" && cmd == "81") {
                val obj81 = JSONObject().apply {
                    put("phase", if (direction == "outbound") "mic_queue_req" else "mic_queue_resp")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                }
                if (direction == "inbound") {
                    val b81 = topFields.firstOrNull { f -> f.fieldNum == 81 && f.wireType == 2 }?.bytesVal
                    val f81 = if (b81 != null) parseFlatPb(b81) else null
                    val qBytes = f81?.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 2 }?.bytesVal
                    if (qBytes != null) {
                        val uids = decodePackedVarints(qBytes)
                        val arr = JSONArray()
                        for (u in uids) arr.put(u)
                        obj81.put("queue_uids", arr)
                        obj81.put("queue_count", uids.size)
                    }
                }
                decJson.put("red_packet_event", obj81)
                return false
            }
            if (svc == "2" && (cmd == "72" || cmd == "90")) {
                val label = if (cmd == "72") "leaderboard" else "room_banner"
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", if (direction == "outbound") "${label}_req" else "${label}_resp")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                })
                return false
            }

            // 1A. Server claim ACK: SVC=2, CMD=41 inbound
            if (direction == "inbound" && svc == "2" && cmd == "41") {
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", "claim_ack")
                    put("room_id", roomId)
                    put("my_uid", myUid)
                    put("code", hdrSummary.optLong("f5", 0L))
                    put("msg", hdrSummary.optString("f6", ""))
                    put("seq", hdrSummary.optLong("f4", 0L))
                })
                strsOut.add("RED_PACKET_CLAIM_ACK code=${hdrSummary.optLong("f5", 0L)}")
                return false
            }

            // 1B. Server wallet/balance ping: SVC=26, CMD=114 inbound
            if (direction == "inbound" && svc == "26" && cmd == "114") {
                val f1Val = topFields.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: 0L
                decJson.put("red_packet_event", JSONObject().apply {
                    put("phase", "wallet_ping")
                    put("my_uid", myUid)
                    put("f1_value", f1Val)
                })
                strsOut.add("RED_PACKET_WALLET_PING f1=$f1Val")
                return false
            }

            // 1C. Global Red Packet banner push: SVC=1001, CMD=9 inbound
            if (direction == "inbound" && svc == "1001" && cmd == "9") {
                val f9Bytes = topFields.firstOrNull { f -> f.fieldNum == 9 && f.wireType == 2 }?.bytesVal
                val f9Fields = if (f9Bytes != null) parseFlatPb(f9Bytes) else null
                if (f9Fields != null) {
                    val pushKind = utf8OrEmpty(f9Fields.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                    val payloadStr = utf8OrEmpty(f9Fields.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                    if (payloadStr.contains("Red Packet", true) || payloadStr.contains("201001")) {
                        decJson.put("red_packet_event", JSONObject().apply {
                            put("phase", "global_banner")
                            put("push_kind", pushKind)
                            put("payload_text", payloadStr)
                        })
                        strsOut.add("RED_PACKET_BANNER $pushKind")
                    }
                }
                return false
            }

            // 1. Client batch claim submission: SVC=2, CMD=41 outbound
            if (direction == "outbound" && svc == "2" && cmd == "41") {
                val f41Bytes = topFields.firstOrNull { f -> f.fieldNum == 41 && f.wireType == 2 }?.bytesVal
                val f41Fields = if (f41Bytes != null) parseFlatPb(f41Bytes) else null
                if (f41Fields != null) {
                    val f1Val = f41Fields.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: 0L
                    val f2Bytes = f41Fields.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 2 }?.bytesVal
                    val dropIds = if (f2Bytes != null) decodePackedVarints(f2Bytes) else emptyList()
                    val arr = JSONArray()
                    for (idVal in dropIds) arr.put(idVal)
                    val claimObj = JSONObject().apply {
                        put("room_id", roomId)
                        put("my_uid", myUid)
                        put("f1_flag", f1Val)
                        put("tapped_count", dropIds.size)
                        put("drop_ids", arr)
                    }
                    decJson.put("red_packet_claim", claimObj)
                    strsOut.add("RED_PACKET_CLAIM tapped=${dropIds.size}")
                }
                return false
            }

            // 2. Server room delta pushes: SVC=1001, CMD=2
            if (direction == "inbound" && svc == "1001" && cmd == "2") {
                val f2Bytes = topFields.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 2 }?.bytesVal ?: return false
                val f2Fields = parseFlatPb(f2Bytes) ?: return false
                val pushType = f2Fields.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: -1L
                val roomVer = f2Fields.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 0 }?.varintVal ?: 0L

                // 2A. Countdown push (type 2053)
                if (pushType == 2053L) {
                    val b2052 = f2Fields.firstOrNull { f -> f.fieldNum == 2052 && f.wireType == 2 }?.bytesVal
                    val f2052 = if (b2052 != null) parseFlatPb(b2052) else null
                    if (f2052 != null) {
                        val countdown = f2052.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: 0L
                        val pool = f2052.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 0 }?.varintVal ?: 0L
                        val uuid = utf8OrEmpty(f2052.firstOrNull { f -> f.fieldNum == 3 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                        decJson.put("red_packet_event", JSONObject().apply {
                            put("phase", "countdown")
                            put("push_type", 2053)
                            put("room_id", roomId)
                            put("room_ver", roomVer)
                            put("countdown_sec", countdown)
                            put("pool_gold", pool)
                            put("uuid", uuid)
                        })
                        strsOut.add("RED_PACKET_COUNTDOWN ${countdown}s pool=$pool uuid=$uuid")
                    }
                    return false
                }

                // 2B. Rain activation push (type 28)
                if (pushType == 28L) {
                    val b29 = f2Fields.firstOrNull { f -> f.fieldNum == 29 && f.wireType == 2 }?.bytesVal
                    val f29 = if (b29 != null) parseFlatPb(b29) else null
                    if (f29 != null) {
                        val uuid = utf8OrEmpty(f29.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                        val blessing = utf8OrEmpty(f29.firstOrNull { f -> f.fieldNum == 4 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                        val sender = f29.firstOrNull { f -> f.fieldNum == 5 && f.wireType == 0 }?.varintVal ?: 0L
                        val dropCount = f29.firstOrNull { f -> f.fieldNum == 7 && f.wireType == 0 }?.varintVal ?: 0L
                        val dropBytes = f29.firstOrNull { f -> f.fieldNum == 2002 && f.wireType == 2 }?.bytesVal
                        val dropIds = if (dropBytes != null) decodePackedVarints(dropBytes) else emptyList()
                        val arr = JSONArray()
                        for (idVal in dropIds) arr.put(idVal)
                        decJson.put("red_packet_event", JSONObject().apply {
                            put("phase", "rain_start")
                            put("push_type", 28)
                            put("room_id", roomId)
                            put("room_ver", roomVer)
                            put("uuid", uuid)
                            put("sender_uid", sender)
                            put("blessing", blessing)
                            put("server_drop_count", if (dropIds.isNotEmpty()) dropIds.size else dropCount.toInt())
                            put("server_drop_ids", arr)
                        })
                        strsOut.add("RED_PACKET_START drops=${dropIds.size} sender=$sender uuid=$uuid")
                    }
                    return false
                }

                // 2C. Final settlement scoreboard broadcast (type 29)
                if (pushType == 29L) {
                    val b30 = f2Fields.firstOrNull { f -> f.fieldNum == 30 && f.wireType == 2 }?.bytesVal ?: return false
                    val f30 = parseFlatPb(b30) ?: return false
                    val senderUid = f30.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 0 }?.varintVal ?: 0L
                    val participants = mutableListOf<Pair<Long, Long>>()
                    for (entryField in f30) {
                        if (entryField.fieldNum == 1 && entryField.wireType == 2) {
                            val sub = parseFlatPb(entryField.bytesVal) ?: continue
                            val uid = sub.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: continue
                            val gold = sub.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 0 }?.varintVal ?: 0L
                            participants.add(Pair(uid, gold))
                        }
                    }
                    if (participants.isNotEmpty()) {
                        val allArr = JSONArray()
                        for (origIdx in participants.indices) {
                            val pair = participants[origIdx]
                            allArr.put(JSONObject().apply {
                                put("i", origIdx)
                                put("uid", pair.first)
                                put("gold", pair.second)
                            })
                        }
                        val ranked = participants.sortedByDescending { pair -> pair.second }
                        var totalGold = 0L
                        var nonzero = 0
                        var myGold = -1L
                        var myRank = -1
                        for (idx in ranked.indices) {
                            val pair = ranked[idx]
                            totalGold += pair.second
                            if (pair.second > 0L) nonzero++
                            if (pair.first == myUid && myRank == -1) {
                                myGold = pair.second
                                myRank = idx + 1
                            }
                        }
                        val topArr = JSONArray()
                        val topLimit = minOf(10, ranked.size)
                        for (idx in 0 until topLimit) {
                            val pair = ranked[idx]
                            topArr.put(JSONObject().apply {
                                put("rank", idx + 1)
                                put("uid", pair.first)
                                put("gold", pair.second)
                            })
                        }
                        val settleObj = JSONObject().apply {
                            put("room_id", roomId)
                            put("room_ver", roomVer)
                            put("sender_uid", senderUid)
                            put("total_participants", ranked.size)
                            put("nonzero_winners", nonzero)
                            put("total_gold_pool", totalGold)
                            put("my_uid", myUid)
                            put("my_gold", myGold)
                            put("my_rank", myRank)
                            put("top_winners", topArr)
                            put("all_participants", allArr)
                        }
                        decJson.put("red_packet_settlement", settleObj)
                        strsOut.add("RED_PACKET_SETTLEMENT my_uid=$myUid my_gold=$myGold rank=$myRank/${ranked.size} pool=$totalGold top1=${ranked[0].first}:${ranked[0].second}")
                        return true
                    }
                }
            }

            // 3. Room join / snapshot (SVC=2, CMD=4 or CMD=1 inbound) -> extract f2047 rain state
            if (direction == "inbound" && svc == "2" && (cmd == "4" || cmd == "1")) {
                val outerFieldNum = if (cmd == "4") 4 else 1
                val outerBytes = topFields.firstOrNull { f -> f.fieldNum == outerFieldNum && f.wireType == 2 }?.bytesVal ?: return false
                val outerFields = parseFlatPb(outerBytes) ?: return false
                val roomBytes = outerFields.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 2 }?.bytesVal ?: return false
                val roomFields = parseFlatPb(roomBytes) ?: return false
                val f2047Bytes = roomFields.firstOrNull { f -> f.fieldNum == 2047 && f.wireType == 2 }?.bytesVal ?: return false
                val f2047 = parseFlatPb(f2047Bytes) ?: return false
                val activeFlag = f2047.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: 0L
                val curSender = f2047.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 0 }?.varintVal ?: 0L
                val curUuid = utf8OrEmpty(f2047.firstOrNull { f -> f.fieldNum == 3 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                val curPool = f2047.firstOrNull { f -> f.fieldNum == 4 && f.wireType == 0 }?.varintVal ?: 0L
                val startMs = f2047.firstOrNull { f -> f.fieldNum == 5 && f.wireType == 0 }?.varintVal ?: 0L
                val endMs = f2047.firstOrNull { f -> f.fieldNum == 6 && f.wireType == 0 }?.varintVal ?: 0L
                val activeStartMs = f2047.firstOrNull { f -> f.fieldNum == 7 && f.wireType == 0 }?.varintVal ?: 0L
                val dropBytes = f2047.firstOrNull { f -> f.fieldNum == 9 && f.wireType == 2 }?.bytesVal
                val dropIds = if (dropBytes != null) decodePackedVarints(dropBytes) else emptyList()

                val evtObj = JSONObject().apply {
                    put("phase", if (activeFlag == 1L) "snapshot_active" else "snapshot_state")
                    put("room_id", roomId)
                    put("active", activeFlag == 1L)
                    put("sender_uid", curSender)
                    put("uuid", curUuid)
                    put("pool_gold", curPool)
                    put("countdown_start_ms", startMs)
                    put("active_start_ms", activeStartMs)
                    put("end_ms", endMs)
                    put("server_drop_count", dropIds.size)
                }
                val f8Bytes = f2047.firstOrNull { f -> f.fieldNum == 8 && f.wireType == 2 }?.bytesVal
                val f8Fields = if (f8Bytes != null) parseFlatPb(f8Bytes) else null
                if (f8Fields != null) {
                    val upSender = f8Fields.firstOrNull { f -> f.fieldNum == 1 && f.wireType == 0 }?.varintVal ?: 0L
                    val upUuid = utf8OrEmpty(f8Fields.firstOrNull { f -> f.fieldNum == 2 && f.wireType == 2 }?.bytesVal ?: ByteArray(0))
                    val upPool = f8Fields.firstOrNull { f -> f.fieldNum == 3 && f.wireType == 0 }?.varintVal ?: 0L
                    val upStart = f8Fields.firstOrNull { f -> f.fieldNum == 4 && f.wireType == 0 }?.varintVal ?: 0L
                    val upEnd = f8Fields.firstOrNull { f -> f.fieldNum == 5 && f.wireType == 0 }?.varintVal ?: 0L
                    val upDropsBytes = f8Fields.firstOrNull { f -> f.fieldNum == 6 && f.wireType == 2 }?.bytesVal
                    val upDrops = if (upDropsBytes != null) decodePackedVarints(upDropsBytes) else emptyList()
                    evtObj.put("upcoming", JSONObject().apply {
                        put("sender_uid", upSender)
                        put("uuid", upUuid)
                        put("pool_gold", upPool)
                        put("start_ms", upStart)
                        put("end_ms", upEnd)
                        put("server_drop_count", upDrops.size)
                    })
                }
                decJson.put("red_packet_event", evtObj)
                strsOut.add("RED_PACKET_SNAPSHOT active=${activeFlag == 1L} pool=$curPool uuid=$curUuid drops=${dropIds.size}")
            }
            return false
        }
    }

    fun feedPushSegment(direction: String, seg: KcpSegment, remoteEndpoint: String = ""): List<DecodedKcpMessage> {
        if (seg.cmd != 81 || seg.data.isEmpty()) return emptyList()
        val key = "$direction|$remoteEndpoint|${seg.conv}"
        val st = streamBuffers.computeIfAbsent(key) { StreamState() }
        val results = mutableListOf<DecodedKcpMessage>()

        synchronized(st) {
            if (st.seenSns.contains(seg.sn)) return emptyList()
            st.seenSns.add(seg.sn)
            if (st.seenSns.size > 4000) {
                val iter = st.seenSns.iterator()
                repeat(1000) { if (iter.hasNext()) { iter.next(); iter.remove() } }
            }

            if (!st.initialized) {
                st.initialized = true
                st.nextExpectedSn = seg.sn
            }
            if (seg.sn < st.nextExpectedSn) return emptyList()

            st.pendingSegs[seg.sn] = seg.data

            if (st.pendingSegs.isNotEmpty() && !st.pendingSegs.containsKey(st.nextExpectedSn)) {
                val earliest = st.pendingSegs.firstKey()
                if (earliest - st.nextExpectedSn > 16L) {
                    st.nextExpectedSn = earliest
                    st.streamBuf = ByteArray(0)
                    st.activeSns.clear()
                }
            }

            val appended = ByteArrayOutputStream()
            if (st.streamBuf.isNotEmpty()) appended.write(st.streamBuf)
            while (st.pendingSegs.containsKey(st.nextExpectedSn)) {
                val chunk = st.pendingSegs.remove(st.nextExpectedSn) ?: break
                appended.write(chunk)
                st.activeSns.add(st.nextExpectedSn)
                st.nextExpectedSn++
            }
            st.streamBuf = appended.toByteArray()

            if (st.streamBuf.size > 524_288) {
                st.streamBuf = ByteArray(0)
                st.activeSns.clear()
                return emptyList()
            }

            var pos = 0
            while (pos + 8 <= st.streamBuf.size) {
                val frameLen = u32le(st.streamBuf, pos).toInt()
                val hdrLen = u32le(st.streamBuf, pos + 4).toInt()
                val total = 4 + frameLen
                if (frameLen < 4 || frameLen > 524_288 || hdrLen < 0 || hdrLen > frameLen - 4) {
                    st.streamBuf = ByteArray(0)
                    st.activeSns.clear()
                    return results
                }
                if (pos + total > st.streamBuf.size) {
                    break
                }

                val hdrBytes = st.streamBuf.copyOfRange(pos + 8, pos + 8 + hdrLen)
                val bodyBytes = st.streamBuf.copyOfRange(pos + 8 + hdrLen, pos + total)
                val hdrPb = ProtobufWireDecoder.decodeWire(hdrBytes)
                val hdrSummary = extractHeaderSummary(hdrPb)

                val svc = if (hdrSummary.has("f2")) hdrSummary.optString("f2") else ""
                val cmd = if (hdrSummary.has("f3")) hdrSummary.optString("f3") else ""
                val snListStr = st.activeSns.joinToString(",")
                val seq = if (hdrSummary.has("f4")) hdrSummary.optString("f4") else snListStr
                val f16 = hdrSummary.optLong("f16", -1L)

                var compression = "none"
                var effectiveBody = bodyBytes
                if (f16 == 4L && bodyBytes.size > 4) {
                    val decomp = decompressRawDeflate(bodyBytes.copyOfRange(4, bodyBytes.size))
                    if (decomp != null) {
                        compression = "raw_deflate"
                        effectiveBody = decomp
                    }
                } else if (bodyBytes.size >= 4) {
                    val innerLen = u32le(bodyBytes, 0).toInt()
                    if (innerLen == bodyBytes.size - 4) {
                        effectiveBody = bodyBytes.copyOfRange(4, bodyBytes.size)
                    }
                }

                val strs = mutableListOf<String>()
                collectUtf8Strings(hdrPb, strs)

                val decJson = JSONObject().apply {
                    put("conv", seg.conv)
                    put("kcp_sns", snListStr)
                    put("format", "weplay_kcp_envelope")
                    put("frame_len", frameLen)
                    put("hdr_len", hdrLen)
                    put("body_len", bodyBytes.size)
                    put("decompressed_body_len", effectiveBody.size)
                    put("compression", compression)
                    put("header_summary", hdrSummary)
                    put("header_pb", hdrPb)
                    put("header_tree", buildReadableTree(hdrBytes, 0))
                }

                val isHugeSettlement = extractRedPacketInsights(
                    direction, svc, cmd, hdrSummary, effectiveBody, decJson, strs
                )
                decJson.put(
                    "body_tree",
                    when {
                        effectiveBody.isEmpty() -> JSONObject()
                        isHugeSettlement -> JSONObject()
                            .put("note", "Full 100% decoded settlement is inside red_packet_settlement (top_winners + all_participants)")
                            .put("decompressed_bytes", effectiveBody.size)
                        else -> buildReadableTree(effectiveBody, 0)
                    }
                )

                val bodyDec = when {
                    effectiveBody.isEmpty() -> JSONObject().put("format", "empty")
                    isHugeSettlement -> JSONObject()
                        .put("format", "red_packet_settlement_summary")
                        .put("decompressed_bytes", effectiveBody.size)
                        .put("note", "Full 1000+ entry scoreboard summarized in red_packet_settlement")
                    else -> {
                        val wire = ProtobufWireDecoder.decodeWire(effectiveBody)
                        if (wire.optBoolean("complete")) {
                            JSONObject().put("format", "protobuf").put("protobuf", wire)
                        } else {
                            ProtobufWireDecoder.decodeGenericBody(effectiveBody)
                        }
                    }
                }

                collectUtf8Strings(bodyDec, strs)
                val strArr = JSONArray(strs.distinct())
                decJson.put("strings", strArr)
                decJson.put("body", bodyDec)

                results.add(
                    DecodedKcpMessage(
                        conv = seg.conv,
                        snList = snListStr,
                        frameLen = frameLen,
                        hdrLen = hdrLen,
                        bodyLen = bodyBytes.size,
                        serviceId = svc,
                        commandId = cmd,
                        seqNum = seq,
                        compression = compression,
                        extractedStrings = strArr,
                        decodedJson = decJson,
                        rawBytes = st.streamBuf.copyOfRange(pos, pos + total)
                    )
                )
                pos += total
            }

            if (pos > 0) {
                st.streamBuf = if (pos < st.streamBuf.size) {
                    st.streamBuf.copyOfRange(pos, st.streamBuf.size)
                } else {
                    ByteArray(0)
                }
                if (st.streamBuf.isEmpty()) {
                    st.activeSns.clear()
                }
            }
        }
        return results
    }

    fun clear() {
        streamBuffers.clear()
    }
}
