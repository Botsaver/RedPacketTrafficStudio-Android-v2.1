package com.research.redpacketstudio

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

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
    val extractedStrings: JSONArray,
    val decodedJson: JSONObject,
    val rawBytes: ByteArray
)

class KcpReassembler {

    private val streamBuffers = ConcurrentHashMap<String, StreamState>()

    private class StreamState {
        val fragBuf = ByteArrayOutputStream()
        val fragSns = mutableListOf<Long>()
        var streamTail = ByteArray(0)
        val seenSns = LinkedHashSet<Long>()
    }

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
    }

    /**
     * Feeds a KCP PUSH (cmd=81) segment, reassembles fragmented frames (frg > 0 -> frg == 0),
     * and unpacks all [4B frame_len LE][4B hdr_len LE][HeaderPB][BodyPB] application frames.
     */
    fun feedPushSegment(direction: String, seg: KcpSegment, remoteEndpoint: String = ""): List<DecodedKcpMessage> {
        if (seg.cmd != 81 || seg.data.isEmpty()) return emptyList()
        val key = "$direction|$remoteEndpoint|${seg.conv}"
        val st = streamBuffers.computeIfAbsent(key) { StreamState() }
        val results = mutableListOf<DecodedKcpMessage>()

        synchronized(st) {
            // Skip duplicate KCP retransmissions
            if (st.seenSns.contains(seg.sn)) return emptyList()
            st.seenSns.add(seg.sn)
            if (st.seenSns.size > 2000) {
                val iter = st.seenSns.iterator()
                repeat(500) { if (iter.hasNext()) { iter.next(); iter.remove() } }
            }

            st.fragBuf.write(seg.data)
            st.fragSns.add(seg.sn)

            // Guard against unbounded growth if a fragment was lost
            if (st.fragBuf.size() > 262_144) {
                st.fragBuf.reset()
                st.fragSns.clear()
                st.streamTail = ByteArray(0)
                return emptyList()
            }

            if (seg.frg != 0) {
                // Wait for final fragment (frg == 0)
                return emptyList()
            }

            val combined = if (st.streamTail.isNotEmpty()) {
                val b = st.fragBuf.toByteArray()
                ByteArray(st.streamTail.size + b.size).also {
                    System.arraycopy(st.streamTail, 0, it, 0, st.streamTail.size)
                    System.arraycopy(b, 0, it, st.streamTail.size, b.size)
                }
            } else {
                st.fragBuf.toByteArray()
            }
            val snListStr = st.fragSns.joinToString(",")
            st.fragBuf.reset()
            st.fragSns.clear()

            // Unpack one or more [4B frame_len][4B hdr_len][HeaderPB][BodyPB] envelopes
            var pos = 0
            var parsedAny = false
            while (pos + 8 <= combined.size) {
                val frameLen = u32le(combined, pos).toInt()
                val hdrLen = u32le(combined, pos + 4).toInt()
                val total = 4 + frameLen
                if (frameLen < 4 || hdrLen < 0 || hdrLen > frameLen - 4) {
                    break
                }
                if (pos + total > combined.size) {
                    // Partial envelope spanning next KCP push
                    break
                }
                val hdrBytes = combined.copyOfRange(pos + 8, pos + 8 + hdrLen)
                val bodyBytes = combined.copyOfRange(pos + 8 + hdrLen, pos + total)
                val hdrPb = ProtobufWireDecoder.decodeWire(hdrBytes)
                val bodyDec = if (bodyBytes.isNotEmpty()) {
                    ProtobufWireDecoder.decodeGenericBody(bodyBytes)
                } else {
                    JSONObject().put("format", "empty")
                }

                val hdrSummary = extractHeaderSummary(hdrPb)
                // Common WePlay header layout: f1=uid/session, f2=svc or cmd, f3=cmd, f4=seq
                val svc = if (hdrSummary.has("f2")) hdrSummary.optString("f2") else ""
                val cmd = if (hdrSummary.has("f3")) hdrSummary.optString("f3") else ""
                val seq = if (hdrSummary.has("f4")) hdrSummary.optString("f4") else snListStr

                val strs = mutableListOf<String>()
                collectUtf8Strings(hdrPb, strs)
                collectUtf8Strings(bodyDec, strs)
                val strArr = JSONArray(strs.distinct())

                val decJson = JSONObject().apply {
                    put("conv", seg.conv)
                    put("kcp_sns", snListStr)
                    put("format", "weplay_kcp_envelope")
                    put("frame_len", frameLen)
                    put("hdr_len", hdrLen)
                    put("body_len", bodyBytes.size)
                    put("header_summary", hdrSummary)
                    put("strings", strArr)
                    put("header_pb", hdrPb)
                    put("body", bodyDec)
                }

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
                        extractedStrings = strArr,
                        decodedJson = decJson,
                        rawBytes = combined.copyOfRange(pos, pos + total)
                    )
                )
                pos += total
                parsedAny = true
            }

            if (pos < combined.size) {
                val rem = combined.copyOfRange(pos, combined.size)
                if (!parsedAny && combined.size <= 8192) {
                    // Fallback: record raw KCP data so nothing is ever lost
                    val gen = ProtobufWireDecoder.decodeGenericBody(combined)
                    val strs = mutableListOf<String>()
                    collectUtf8Strings(gen, strs)
                    val decJson = JSONObject().apply {
                        put("conv", seg.conv)
                        put("kcp_sns", snListStr)
                        put("format", "kcp_raw_data")
                        put("strings", JSONArray(strs.distinct()))
                        put("inner", gen)
                    }
                    results.add(
                        DecodedKcpMessage(
                            conv = seg.conv,
                            snList = snListStr,
                            frameLen = combined.size,
                            hdrLen = 0,
                            bodyLen = combined.size,
                            serviceId = "",
                            commandId = "",
                            seqNum = snListStr,
                            extractedStrings = JSONArray(strs.distinct()),
                            decodedJson = decJson,
                            rawBytes = combined
                        )
                    )
                    st.streamTail = ByteArray(0)
                } else {
                    st.streamTail = if (rem.size <= 65536) rem else ByteArray(0)
                }
            } else {
                st.streamTail = ByteArray(0)
            }
        }
        return results
    }

    fun clear() {
        streamBuffers.clear()
    }
}
