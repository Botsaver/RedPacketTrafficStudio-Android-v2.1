package com.research.redpacketstudio

import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class PacketRecord(
    val artifactId: Long,
    val sessionId: Long,
    val packetIndex: Int,
    val timestamp: String,
    val timestampEpoch: Double,
    val direction: String,
    val transport: String,
    val appProtocol: String,
    val src: String,
    val dst: String,
    val serviceId: String,
    val commandId: String,
    val eventId: String,
    val seqNum: String,
    val payloadSize: Int,
    val rawHex: String,
    val decodedJson: String,
    val decoderStatus: String,
    val compression: String,
    val searchableText: String
)

object PacketDecoders {

    private val hexTokenRegex = Regex("\\b(?:[0-9a-fA-F]{2}[\\s:,-]?){8,}\\b")
    private val svcCmdRegex = Regex("(?i)(?:svc|service[_\\s-]*id)\\s*[:=]\\s*(\\d+).*?(?:cmd|command[_\\s-]*id)\\s*[:=]\\s*(\\d+)")

    private fun epochToIso(epochSec: Double): String {
        if (epochSec <= 0.0) return ""
        return try {
            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            sdf.format(Date((epochSec * 1000.0).toLong()))
        } catch (_: Exception) { "" }
    }

    private fun u16be(b: ByteArray, o: Int): Int = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun u16le(b: ByteArray, o: Int): Int = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)
    private fun u32be(b: ByteArray, o: Int): Long =
        ((b[o].toLong() and 0xFF) shl 24) or ((b[o + 1].toLong() and 0xFF) shl 16) or
            ((b[o + 2].toLong() and 0xFF) shl 8) or (b[o + 3].toLong() and 0xFF)
    private fun u32le(b: ByteArray, o: Int): Long =
        (b[o].toLong() and 0xFF) or ((b[o + 1].toLong() and 0xFF) shl 8) or
            ((b[o + 2].toLong() and 0xFF) shl 16) or ((b[o + 3].toLong() and 0xFF) shl 24)

    fun parseTlsClientHello(payload: ByteArray): JSONObject? {
        if (payload.size < 43 || (payload[0].toInt() and 0xFF) != 0x16 || (payload[5].toInt() and 0xFF) != 0x01) return null
        return try {
            var pos = 43
            val sidLen = payload[pos].toInt() and 0xFF
            pos += 1 + sidLen
            if (pos + 2 > payload.size) return null
            val csLen = u16be(payload, pos)
            pos += 2 + csLen
            if (pos + 1 > payload.size) return null
            val compLen = payload[pos].toInt() and 0xFF
            pos += 1 + compLen
            if (pos + 2 > payload.size) return null
            val extEnd = minOf(payload.size, pos + 2 + u16be(payload, pos))
            pos += 2
            var sni: String? = null
            val alpnList = JSONArray()
            while (pos + 4 <= extEnd) {
                val etype = u16be(payload, pos)
                val elen = u16be(payload, pos + 2)
                pos += 4
                if (etype == 0x0000 && pos + 5 <= payload.size) {
                    val nameLen = u16be(payload, pos + 3)
                    if (pos + 5 + nameLen <= payload.size) {
                        sni = String(payload, pos + 5, nameLen, StandardCharsets.US_ASCII)
                    }
                } else if (etype == 0x0010 && pos + 2 <= payload.size) {
                    var ap = pos + 2
                    val aEnd = minOf(payload.size, pos + elen)
                    while (ap < aEnd) {
                        val ln = payload[ap].toInt() and 0xFF
                        ap++
                        if (ln > 0 && ap + ln <= aEnd) {
                            alpnList.put(String(payload, ap, ln, StandardCharsets.US_ASCII))
                            ap += ln
                        } else break
                    }
                }
                pos += elen
            }
            if (sni == null && alpnList.length() == 0) return null
            JSONObject().apply {
                if (sni != null) put("sni", sni)
                if (alpnList.length() > 0) put("alpn", alpnList)
                put("tls_handshake", "ClientHello")
            }
        } catch (_: Exception) { null }
    }

    fun parseDns(payload: ByteArray): JSONObject? {
        if (payload.size < 12) return null
        return try {
            val txid = u16be(payload, 0)
            val flags = u16be(payload, 2)
            val qd = u16be(payload, 4)
            val an = u16be(payload, 6)
            var pos = 12
            val labels = mutableListOf<String>()
            while (pos < payload.size) {
                val ln = payload[pos].toInt() and 0xFF
                pos++
                if (ln == 0) break
                if (ln > 63 || pos + ln > payload.size) return null
                labels.add(String(payload, pos, ln, StandardCharsets.US_ASCII))
                pos += ln
            }
            if (labels.isEmpty()) return null
            JSONObject().apply {
                put("txid", "0x${txid.toString(16)}")
                put("is_response", (flags and 0x8000) != 0)
                put("questions", qd)
                put("answers", an)
                put("query_name", labels.joinToString("."))
            }
        } catch (_: Exception) { null }
    }

    fun parseHttp(payload: ByteArray): JSONObject? {
        val headPreview = String(payload, 0, minOf(payload.size, 16), StandardCharsets.ISO_8859_1)
        val prefixes = listOf("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "HTTP/1.")
        if (prefixes.none { headPreview.startsWith(it) }) return null

        var sep = -1
        for (i in 0..payload.size - 4) {
            if (payload[i] == 13.toByte() && payload[i + 1] == 10.toByte() &&
                payload[i + 2] == 13.toByte() && payload[i + 3] == 10.toByte()
            ) {
                sep = i
                break
            }
        }
        val headBytes = if (sep == -1) payload else payload.copyOfRange(0, sep)
        val bodyBytes = if (sep == -1) ByteArray(0) else payload.copyOfRange(sep + 4, payload.size)
        val lines = String(headBytes, StandardCharsets.ISO_8859_1).split("\r\n")
        val startLine = lines.firstOrNull() ?: ""
        val headers = JSONObject()
        for (i in 1 until lines.size) {
            val idx = lines[i].indexOf(':')
            if (idx > 0) {
                val k = lines[i].substring(0, idx).trim()
                val v = lines[i].substring(idx + 1).trim()
                headers.put(k, Redactor.redactHeader(k, v))
            }
        }
        val decomp = ProtobufWireDecoder.detectAndDecompress(bodyBytes)
        val bodyDecoded = ProtobufWireDecoder.decodeGenericBody(decomp.data)
        return JSONObject().apply {
            put("start_line", Redactor.redactText(startLine))
            put("headers", headers)
            put("body_size", bodyBytes.size)
            put("body_compression", decomp.method)
            put("body", bodyDecoded)
            if (startLine.startsWith("HTTP/")) {
                put("http_kind", "response")
                put("status_code", startLine.split(" ").getOrNull(1) ?: "")
            } else {
                val parts = startLine.split(" ")
                put("http_kind", "request")
                put("method", parts.getOrNull(0) ?: "")
                put("path", Redactor.redactText(parts.getOrNull(1) ?: ""))
            }
        }
    }

    fun parseWebSocket(payload: ByteArray): JSONObject? {
        if (payload.size < 2) return null
        val b0 = payload[0].toInt() and 0xFF
        val b1 = payload[1].toInt() and 0xFF
        val rsv = (b0 shr 4) and 0x07
        val opcode = b0 and 0x0F
        if (rsv != 0 || opcode !in listOf(0, 1, 2, 8, 9, 10)) return null
        val masked = (b1 and 0x80) != 0
        var plen = (b1 and 0x7F).toLong()
        var pos = 2
        if (plen == 126L) {
            if (payload.size < 4) return null
            plen = u16be(payload, 2).toLong()
            pos = 4
        } else if (plen == 127L) {
            if (payload.size < 10) return null
            plen = ByteBuffer.wrap(payload, 2, 8).order(ByteOrder.BIG_ENDIAN).long
            pos = 10
        }
        var maskKey: ByteArray? = null
        if (masked) {
            if (payload.size < pos + 4) return null
            maskKey = payload.copyOfRange(pos, pos + 4)
            pos += 4
        }
        if (plen <= 0 || plen > 10_000_000 || pos + plen.toInt() > payload.size) return null
        val data = payload.copyOfRange(pos, pos + plen.toInt())
        if (maskKey != null) {
            for (i in data.indices) {
                data[i] = (data[i].toInt() xor maskKey[i % 4].toInt()).toByte()
            }
        }
        val decomp = ProtobufWireDecoder.detectAndDecompress(data)
        return JSONObject().apply {
            put("fin", (b0 and 0x80) != 0)
            put("opcode", opcode)
            put("masked", masked)
            put("length", plen)
            put("compression", decomp.method)
            put("payload", ProtobufWireDecoder.decodeGenericBody(decomp.data))
        }
    }

    private fun decodeLengthPrefixedPbEnvelope(inner: ByteArray): JSONObject? {
        if (inner.size < 8) return null
        val frameLen = u32le(inner, 0).toInt()
        val hdrLen = u32le(inner, 4).toInt()
        if (frameLen < 4 || hdrLen < 0 || hdrLen > frameLen - 4 || 4 + frameLen > inner.size) return null
        val hdrBytes = inner.copyOfRange(8, 8 + hdrLen)
        val bodyBytes = inner.copyOfRange(8 + hdrLen, 4 + frameLen)
        val hdrPb = ProtobufWireDecoder.decodeWire(hdrBytes)
        if (!hdrPb.optBoolean("complete")) return null
        val bodyDec = if (bodyBytes.isNotEmpty()) ProtobufWireDecoder.decodeGenericBody(bodyBytes) else JSONObject().put("format", "empty")
        return JSONObject().apply {
            put("format", "envelope_protobuf")
            put("frame_len", frameLen)
            put("hdr_len", hdrLen)
            put("body_len", bodyBytes.size)
            put("header_pb", hdrPb)
            put("body_decoded", bodyDec)
        }
    }

    fun parseKcp(payload: ByteArray): JSONObject? {
        if (payload.size < 24) return null
        val conv = u32le(payload, 0)
        val cmd = payload[4].toInt() and 0xFF
        val frg = payload[5].toInt() and 0xFF
        val wnd = u16le(payload, 6)
        val ts = u32le(payload, 8)
        val sn = u32le(payload, 12)
        val una = u32le(payload, 16)
        val length = u32le(payload, 20).toInt()
        if (cmd !in 81..84 || length < 0 || 24 + length > payload.size) return null
        val inner = payload.copyOfRange(24, 24 + length)
        val env = if (cmd == 81 && inner.size >= 8) decodeLengthPrefixedPbEnvelope(inner) else null
        return JSONObject().apply {
            put("conv", "0x${conv.toString(16).uppercase(Locale.US).padStart(8, '0')}")
            put("kcp_cmd", cmd)
            put("frg", frg)
            put("wnd", wnd)
            put("ts", ts)
            put("sn", sn)
            put("una", una)
            put("kcp_len", length)
            put("inner", env ?: ProtobufWireDecoder.decodeGenericBody(inner))
        }
    }

    private fun extractIds(obj: JSONObject?): Array<String> {
        if (obj == null) return arrayOf("", "", "", "")
        var svc = ""; var cmd = ""; var evt = ""; var seq = ""
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val lk = k.lowercase(Locale.US)
            val v = obj.opt(k)?.toString() ?: continue
            if (v.isEmpty() || v == "null") continue
            if (svc.isEmpty() && lk in listOf("service_id", "service", "svc", "svcid")) svc = v
            if (cmd.isEmpty() && lk in listOf("command_id", "command", "cmd", "cmdid", "method", "action", "op")) cmd = v
            if (evt.isEmpty() && lk in listOf("event_id", "event", "eventtype", "event_type", "type", "msg_type")) evt = v
            if (seq.isEmpty() && lk in listOf("seq", "seq_num", "sequence", "sn", "req_id", "msg_id")) seq = v
        }
        return arrayOf(svc, cmd, evt, seq)
    }

    /**
     * Decodes a live transport payload (used directly by TrafficCaptureVpnService for BOTH TCP & UDP).
     */
    fun decodeLiveTransportPayload(
        artifactId: Long,
        sessionId: Long,
        packetIndex: Int,
        tsMillis: Long,
        direction: String,
        transport: String,
        src: String,
        dst: String,
        sport: Int,
        dport: Int,
        seqNumInit: String,
        payload: ByteArray,
        knownHost: String = ""
    ): PacketRecord {
        val tsSec = tsMillis / 1000.0
        var seqNum = seqNumInit
        if (payload.isEmpty()) {
            return PacketRecord(
                artifactId, sessionId, packetIndex, epochToIso(tsSec), tsSec,
                direction, transport, "${transport}_CTRL", src, dst, "", "", "", seqNum,
                0, "", "{}", "empty_payload", "none", "$src $dst $knownHost"
            )
        }

        var appProto = transport
        var decoded = JSONObject()
        var status = "raw_only"
        var comp = "none"

        if (sport == 53 || dport == 53) {
            val dns = parseDns(payload)
            if (dns != null) { appProto = "DNS"; decoded = dns; status = "decoded" }
        }
        if (status == "raw_only" && transport == "TCP") {
            val tlsHello = parseTlsClientHello(payload)
            if (tlsHello != null) {
                appProto = "TLS_SNI"
                decoded = tlsHello
                status = "metadata_only"
            } else if (payload.size > 5 && (payload[0].toInt() and 0xFF) in listOf(0x14, 0x15, 0x16, 0x17) &&
                payload[1] == 0x03.toByte() && payload[2].toInt() in 1..4
            ) {
                appProto = "TLS_ENCRYPTED"
                decoded = JSONObject().apply {
                    put("record_type", payload[0].toInt() and 0xFF)
                    put("payload_bytes", payload.size)
                    if (knownHost.isNotEmpty()) put("sni_host", knownHost)
                    put("note", "TLS encrypted app data; SNI/timing/size captured. Import decrypted HAR for body.")
                }
                status = "encrypted"
            } else {
                val http = parseHttp(payload)
                if (http != null) {
                    appProto = "HTTP"
                    decoded = http
                    status = "decoded"
                    comp = http.optString("body_compression", "none")
                } else {
                    val ws = parseWebSocket(payload)
                    if (ws != null) {
                        appProto = "WEBSOCKET"
                        decoded = ws
                        status = "decoded"
                        comp = ws.optString("compression", "none")
                    }
                }
            }
        }
        if (status == "raw_only" && transport == "UDP") {
            val kcp = parseKcp(payload)
            if (kcp != null) {
                appProto = "KCP"
                decoded = kcp
                status = "decoded"
                seqNum = kcp.optString("sn", seqNum)
            } else if ((payload[0].toInt() and 0x80) != 0 && (dport == 443 || sport == 443)) {
                appProto = "QUIC_UDP"
                decoded = JSONObject().apply {
                    put("quic_header_byte", String.format("0x%02x", payload[0].toInt() and 0xFF))
                    if (knownHost.isNotEmpty()) put("host", knownHost)
                    put("ascii_strings", ProtobufWireDecoder.extractAsciiStrings(payload))
                }
                status = "encrypted"
            }
        }
        if (status == "raw_only") {
            // Try length-prefixed [4B frame_len LE][4B hdr_len LE][HeaderPB][BodyPB] envelope on ANY TCP or UDP port
            val env = if (sport != 443 && dport != 443 && payload.size >= 8) decodeLengthPrefixedPbEnvelope(payload) else null
            if (env != null) {
                decoded = env
                appProto = "${transport}_ENVELOPE_PB"
                status = "decoded"
            } else {
                val gen = ProtobufWireDecoder.decodeGenericBody(payload)
                decoded = gen
                comp = gen.optString("compression", "none")
                val fmt = gen.optString("format", "binary")
                when (fmt) {
                    "json", "text", "protobuf", "framed_protobuf", "framed_compressed" -> {
                        appProto = "${transport}_${fmt.uppercase(Locale.US)}"
                        status = "decoded"
                    }
                    "protobuf_partial" -> {
                        appProto = "${transport}_PROTOBUF"
                        status = "partial"
                    }
                    else -> { status = "undecodable" }
                }
            }
        }

        if (knownHost.isNotEmpty() && !decoded.has("sni_host") && !decoded.has("sni")) {
            decoded.put("resolved_host", knownHost)
        }

        val idSource = decoded.optJSONObject("body")?.optJSONObject("data")
            ?: decoded.optJSONObject("data")
            ?: decoded
        val ids = extractIds(idSource)
        if (ids[0].isEmpty() && decoded.optString("format") == "envelope_protobuf") {
            val hFields = decoded.optJSONObject("header_pb")?.optJSONArray("fields")
            if (hFields != null) {
                for (fi in 0 until hFields.length()) {
                    val fo = hFields.optJSONObject(fi) ?: continue
                    when (fo.optInt("field", 0)) {
                        2 -> if (fo.has("value")) ids[0] = fo.optLong("value").toString()
                        3 -> if (fo.has("value")) ids[1] = fo.optLong("value").toString()
                        4 -> if (fo.has("value")) ids[3] = fo.optLong("value").toString()
                    }
                }
            }
        }
        val decodedStr = decoded.toString()
        val displayDst = if (knownHost.isNotEmpty() && direction == "outbound") "$knownHost ($dst)" else dst
        val displaySrc = if (knownHost.isNotEmpty() && direction == "inbound") "$knownHost ($src)" else src
        val search = Redactor.redactText("$displaySrc $displayDst $knownHost $appProto $decodedStr").take(6000)

        return PacketRecord(
            artifactId, sessionId, packetIndex, epochToIso(tsSec), tsSec,
            direction, transport, appProto, displaySrc, displayDst,
            ids[0], ids[1], ids[2], ids[3].ifEmpty { seqNum },
            payload.size, Redactor.bytesToHex(payload, 4096), decodedStr, status, comp, search
        )
    }

    // ----- PCAP / PCAPNG Offline File Parsing -----

    private data class RawFrame(val tsSec: Double, val linkType: Int, val data: ByteArray)

    private fun iterPcap(raw: ByteArray): List<RawFrame> {
        if (raw.size < 24) return emptyList()
        val m0 = raw[0].toInt() and 0xFF
        val m1 = raw[1].toInt() and 0xFF
        val m2 = raw[2].toInt() and 0xFF
        val m3 = raw[3].toInt() and 0xFF
        val little: Boolean
        val nano: Boolean
        when {
            m0 == 0xD4 && m1 == 0xC3 && m2 == 0xB2 && m3 == 0xA1 -> { little = true; nano = false }
            m0 == 0x4D && m1 == 0x3C && m2 == 0xB2 && m3 == 0xA1 -> { little = true; nano = true }
            m0 == 0xA1 && m1 == 0xB2 && m2 == 0xC3 && m3 == 0xD4 -> { little = false; nano = false }
            m0 == 0xA1 && m1 == 0xB2 && m2 == 0x3C && m3 == 0x4D -> { little = false; nano = true }
            else -> return emptyList()
        }
        val linkType = (if (little) u32le(raw, 20) else u32be(raw, 20)).toInt()
        var pos = 24
        val out = mutableListOf<RawFrame>()
        while (pos + 16 <= raw.size) {
            val tsSec = if (little) u32le(raw, pos) else u32be(raw, pos)
            val tsSub = if (little) u32le(raw, pos + 4) else u32be(raw, pos + 4)
            val inclLen = (if (little) u32le(raw, pos + 8) else u32be(raw, pos + 8)).toInt()
            pos += 16
            if (inclLen < 0 || pos + inclLen > raw.size) break
            val ts = tsSec.toDouble() + (tsSub.toDouble() / if (nano) 1e9 else 1e6)
            out.add(RawFrame(ts, linkType, raw.copyOfRange(pos, pos + inclLen)))
            pos += inclLen
        }
        return out
    }

    private fun iterPcapng(raw: ByteArray): List<RawFrame> {
        var pos = 0
        val ifaces = mutableListOf<Int>()
        val out = mutableListOf<RawFrame>()
        while (pos + 12 <= raw.size) {
            val btype = u32le(raw, pos)
            val blen = u32le(raw, pos + 4).toInt()
            if (blen < 12 || pos + blen > raw.size) break
            val bodyStart = pos + 8
            val bodyLen = blen - 12
            if (btype == 0x00000001L && bodyLen >= 2) {
                ifaces.add(u16le(raw, bodyStart))
            } else if (btype == 0x00000006L && bodyLen >= 20) {
                val ifaceId = u32le(raw, bodyStart).toInt()
                val tsHi = u32le(raw, bodyStart + 4)
                val tsLo = u32le(raw, bodyStart + 8)
                val capLen = u32le(raw, bodyStart + 12).toInt()
                val ts = (((tsHi shl 32) or tsLo).toDouble()) / 1e6
                val lt = ifaces.getOrElse(ifaceId) { 1 }
                val pStart = bodyStart + 20
                if (capLen >= 0 && pStart + capLen <= pos + blen - 4) {
                    out.add(RawFrame(ts, lt, raw.copyOfRange(pStart, pStart + capLen)))
                }
            } else if (btype == 0x00000003L && bodyLen >= 4) {
                val lt = ifaces.firstOrNull() ?: 1
                out.add(RawFrame(0.0, lt, raw.copyOfRange(bodyStart + 4, bodyStart + bodyLen)))
            }
            pos += blen
        }
        return out
    }

    private fun extractIp(linkType: Int, frame: ByteArray): ByteArray? {
        return when (linkType) {
            1 -> {
                if (frame.size < 14) return null
                var et = u16be(frame, 12)
                var off = 14
                if (et == 0x8100 && frame.size >= 18) { et = u16be(frame, 16); off = 18 }
                if (et == 0x0800 || et == 0x86DD) frame.copyOfRange(off, frame.size) else null
            }
            101 -> frame
            113 -> if (frame.size >= 16) frame.copyOfRange(16, frame.size) else null
            276 -> if (frame.size >= 20) frame.copyOfRange(20, frame.size) else null
            0, 108 -> if (frame.size >= 4) frame.copyOfRange(4, frame.size) else null
            else -> null
        }
    }

    private fun decodeNetworkFrame(idx: Int, rf: RawFrame, artifactId: Long, sessionId: Long): PacketRecord {
        val ip = extractIp(rf.linkType, rf.data)
        if (ip == null || ip.size < 20) {
            return PacketRecord(
                artifactId, sessionId, idx, epochToIso(rf.tsSec), rf.tsSec,
                "unknown", "RAW", "UNKNOWN", "", "", "", "", "", "",
                rf.data.size, Redactor.bytesToHex(rf.data, 2048), "{}", "undecodable", "none", ""
            )
        }
        val ver = (ip[0].toInt() and 0xFF) ushr 4
        val proto: Int
        val srcIp: String
        val dstIp: String
        val l4: ByteArray
        if (ver == 4) {
            val ihl = (ip[0].toInt() and 0x0F) * 4
            if (ihl < 20 || ihl > ip.size) return PacketRecord(
                artifactId, sessionId, idx, epochToIso(rf.tsSec), rf.tsSec,
                "unknown", "IPv4", "MALFORMED", "", "", "", "", "", "",
                ip.size, Redactor.bytesToHex(ip, 1024), "{}", "malformed", "none", ""
            )
            proto = ip[9].toInt() and 0xFF
            srcIp = InetAddress.getByAddress(ip.copyOfRange(12, 16)).hostAddress ?: ""
            dstIp = InetAddress.getByAddress(ip.copyOfRange(16, 20)).hostAddress ?: ""
            l4 = ip.copyOfRange(ihl, ip.size)
        } else if (ver == 6 && ip.size >= 40) {
            proto = ip[6].toInt() and 0xFF
            srcIp = InetAddress.getByAddress(ip.copyOfRange(8, 24)).hostAddress ?: ""
            dstIp = InetAddress.getByAddress(ip.copyOfRange(24, 40)).hostAddress ?: ""
            l4 = ip.copyOfRange(40, ip.size)
        } else {
            return PacketRecord(
                artifactId, sessionId, idx, epochToIso(rf.tsSec), rf.tsSec,
                "unknown", "RAW", "UNKNOWN", "", "", "", "", "", "",
                ip.size, Redactor.bytesToHex(ip, 1024), "{}", "undecodable", "none", ""
            )
        }

        val transport: String
        var sport = 0
        var dport = 0
        var seqNum = ""
        val payload: ByteArray

        if (proto == 6 && l4.size >= 20) {
            transport = "TCP"
            sport = u16be(l4, 0)
            dport = u16be(l4, 2)
            seqNum = u32be(l4, 4).toString()
            val dataOff = ((l4[12].toInt() and 0xFF) ushr 4) * 4
            payload = if (dataOff in 20..l4.size) l4.copyOfRange(dataOff, l4.size) else ByteArray(0)
        } else if (proto == 17 && l4.size >= 8) {
            transport = "UDP"
            sport = u16be(l4, 0)
            dport = u16be(l4, 2)
            val ulen = u16be(l4, 4)
            val end = if (ulen >= 8) minOf(ulen, l4.size) else l4.size
            payload = l4.copyOfRange(8, end)
        } else {
            return PacketRecord(
                artifactId, sessionId, idx, epochToIso(rf.tsSec), rf.tsSec,
                "unknown", "IP_PROTO_$proto", "OTHER", srcIp, dstIp, "", "", "", "",
                l4.size, Redactor.bytesToHex(l4, 1024), "{}", "raw_only", "none", "$srcIp $dstIp"
            )
        }

        val isPrivSrc = srcIp.startsWith("10.") || srcIp.startsWith("192.168.") || srcIp.startsWith("172.16.") || srcIp.startsWith("127.")
        val isPrivDst = dstIp.startsWith("10.") || dstIp.startsWith("192.168.") || dstIp.startsWith("172.16.") || dstIp.startsWith("127.")
        val direction = when {
            isPrivSrc && !isPrivDst -> "outbound"
            isPrivDst && !isPrivSrc -> "inbound"
            else -> "unknown"
        }

        return decodeLiveTransportPayload(
            artifactId, sessionId, idx, (rf.tsSec * 1000.0).toLong(),
            direction, transport, "$srcIp:$sport", "$dstIp:$dport",
            sport, dport, seqNum, payload
        )
    }

    fun ingestPcap(raw: ByteArray, artifactId: Long, sessionId: Long): List<PacketRecord> {
        val frames = if (raw.size >= 4 && raw[0] == 0x0A.toByte() && raw[1] == 0x0D.toByte() &&
            raw[2] == 0x0D.toByte() && raw[3] == 0x0A.toByte()
        ) iterPcapng(raw) else iterPcap(raw)
        val reasm = KcpReassembler()
        val out = mutableListOf<PacketRecord>()
        var idx = 0
        for (rf in frames) {
            val ip = extractIp(rf.linkType, rf.data)
            if (ip != null && ip.size >= 28 && ((ip[0].toInt() and 0xFF) ushr 4) == 4 && (ip[9].toInt() and 0xFF) == 17) {
                val ihl = (ip[0].toInt() and 0x0F) * 4
                if (ihl >= 20 && ihl + 8 <= ip.size) {
                    val sport = u16be(ip, ihl)
                    val dport = u16be(ip, ihl + 2)
                    val ulen = u16be(ip, ihl + 4)
                    val end = if (ulen >= 8) minOf(ihl + ulen, ip.size) else ip.size
                    val udpPay = ip.copyOfRange(ihl + 8, end)
                    if (udpPay.size >= 24) {
                        val segs = KcpReassembler.parseAllKcpSegments(udpPay)
                        if (segs.isNotEmpty()) {
                            val srcIp = InetAddress.getByAddress(ip.copyOfRange(12, 16)).hostAddress ?: ""
                            val dstIp = InetAddress.getByAddress(ip.copyOfRange(16, 20)).hostAddress ?: ""
                            val isPrivSrc = srcIp.startsWith("10.") || srcIp.startsWith("192.168.") || srcIp.startsWith("172.16.")
                            val dir = if (isPrivSrc) "outbound" else "inbound"
                            val remoteEp = if (dir == "outbound") "$dstIp:$dport" else "$srcIp:$sport"
                            for (seg in segs) {
                                if (seg.cmd == 81 && seg.data.isNotEmpty()) {
                                    for (dm in reasm.feedPushSegment(dir, seg, remoteEp)) {
                                        idx++
                                        val dStr = dm.decodedJson.toString()
                                        out.add(
                                            PacketRecord(
                                                artifactId, sessionId, idx, epochToIso(rf.tsSec), rf.tsSec,
                                                dir, "UDP", "KCP_MSG", "$srcIp:$sport", "$dstIp:$dport",
                                                dm.serviceId, dm.commandId, dm.conv, dm.seqNum,
                                                dm.rawBytes.size, Redactor.bytesToHex(dm.rawBytes, 16384),
                                                dStr, "decoded", dm.compression,
                                                Redactor.redactText("KCP_MSG $dir svc:${dm.serviceId} cmd:${dm.commandId} ${dm.extractedStrings} $dStr").take(6000)
                                            )
                                        )
                                    }
                                }
                            }
                            continue
                        }
                    }
                }
            }
            idx++
            out.add(decodeNetworkFrame(idx, rf, artifactId, sessionId))
        }
        return out
    }

    fun ingestHar(text: String, artifactId: Long, sessionId: Long): List<PacketRecord> {
        val root = JSONObject(text)
        val entries = root.optJSONObject("log")?.optJSONArray("entries") ?: return emptyList()
        val out = mutableListOf<PacketRecord>()
        var idx = 0
        for (i in 0 until entries.length()) {
            val e = entries.optJSONObject(i) ?: continue
            idx++
            val req = e.optJSONObject("request") ?: JSONObject()
            val res = e.optJSONObject("response") ?: JSONObject()
            val ts = e.optString("startedDateTime", "")
            val url = Redactor.redactText(req.optString("url", ""))
            val method = req.optString("method", "")
            val statusCode = res.optInt("status", 0)

            val reqHeaders = JSONObject()
            val rha = req.optJSONArray("headers") ?: JSONArray()
            for (h in 0 until rha.length()) {
                val ho = rha.optJSONObject(h) ?: continue
                val hn = ho.optString("name", "")
                reqHeaders.put(hn, Redactor.redactHeader(hn, ho.optString("value", "")))
            }
            val resHeaders = JSONObject()
            val sha = res.optJSONArray("headers") ?: JSONArray()
            for (h in 0 until sha.length()) {
                val ho = sha.optJSONObject(h) ?: continue
                val hn = ho.optString("name", "")
                resHeaders.put(hn, Redactor.redactHeader(hn, ho.optString("value", "")))
            }

            val reqBodyText = req.optJSONObject("postData")?.optString("text", "") ?: ""
            val contentObj = res.optJSONObject("content") ?: JSONObject()
            val resText = contentObj.optString("text", "")
            val resDecoded = if (contentObj.optString("encoding") == "base64" && resText.isNotEmpty()) {
                try {
                    ProtobufWireDecoder.decodeGenericBody(Redactor.decodeBase64Pure(resText))
                } catch (_: Exception) {
                    JSONObject().put("format", "base64_error")
                }
            } else {
                ProtobufWireDecoder.decodeGenericBody(resText.toByteArray(StandardCharsets.UTF_8))
            }

            val decoded = JSONObject().apply {
                put("url", url)
                put("method", method)
                put("status", statusCode)
                put("request_headers", reqHeaders)
                put("request_body", ProtobufWireDecoder.decodeGenericBody(reqBodyText.toByteArray(StandardCharsets.UTF_8)))
                put("response_headers", resHeaders)
                put("response_body", resDecoded)
            }
            val dStr = decoded.toString()
            val ids = extractIds(resDecoded.optJSONObject("data"))
            out.add(
                PacketRecord(
                    artifactId, sessionId, idx, ts, 0.0, "req_res", "HTTPS_HAR",
                    if (resDecoded.optString("format") == "json") "HTTP_JSON" else "HTTP",
                    "client", url, ids[0], ids[1].ifEmpty { method }, ids[2].ifEmpty { statusCode.toString() },
                    ids[3].ifEmpty { idx.toString() }, reqBodyText.length + resText.length,
                    Redactor.bytesToHex(resText.toByteArray(StandardCharsets.UTF_8), 2048),
                    dStr, "decoded", "none", Redactor.redactText("$url $dStr").take(6000)
                )
            )

            val wsArr = e.optJSONArray("_webSocketMessages") ?: continue
            for (w in 0 until wsArr.length()) {
                val wm = wsArr.optJSONObject(w) ?: continue
                idx++
                val wType = wm.optString("type", "receive")
                val wData = wm.optString("data", "")
                val wTime = wm.optDouble("time", 0.0)
                val wDec = ProtobufWireDecoder.decodeGenericBody(wData.toByteArray(StandardCharsets.UTF_8))
                val wIds = extractIds(wDec.optJSONObject("data"))
                val wObj = JSONObject().put("url", url).put("ws_type", wType).put("payload", wDec)
                val wStr = wObj.toString()
                out.add(
                    PacketRecord(
                        artifactId, sessionId, idx, epochToIso(wTime), wTime,
                        if (wType == "send") "outbound" else "inbound",
                        "WSS_HAR", "WEBSOCKET",
                        if (wType == "send") "client" else url,
                        if (wType == "send") url else "client",
                        wIds[0], wIds[1], wIds[2], wIds[3].ifEmpty { idx.toString() },
                        wData.length, Redactor.bytesToHex(wData.toByteArray(StandardCharsets.UTF_8), 2048),
                        wStr, "decoded", "none", Redactor.redactText("$url $wStr").take(6000)
                    )
                )
            }
        }
        return out
    }

    fun ingestJsonOrJsonl(text: String, fileName: String, artifactId: Long, sessionId: Long): List<PacketRecord> {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return emptyList()
        val records = mutableListOf<JSONObject>()
        if (fileName.lowercase(Locale.US).endsWith(".jsonl")) {
            for (line in trimmed.lines()) {
                val l = line.trim()
                if (l.isEmpty()) continue
                try { records.add(JSONObject(l)) } catch (_: Exception) {
                    records.add(JSONObject().put("raw_line", l).put("parse_error", true))
                }
            }
        } else {
            if (trimmed.startsWith("{")) {
                val obj = JSONObject(trimmed)
                if (obj.has("log") && obj.optJSONObject("log")?.has("entries") == true) {
                    return ingestHar(trimmed, artifactId, sessionId)
                }
                val packetsArr = obj.optJSONArray("packets")
                if (packetsArr != null) {
                    for (i in 0 until packetsArr.length()) {
                        packetsArr.optJSONObject(i)?.let { records.add(it) }
                    }
                } else {
                    records.add(obj)
                }
            } else if (trimmed.startsWith("[")) {
                val arr = JSONArray(trimmed)
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { records.add(it) }
                }
            }
        }

        val out = mutableListOf<PacketRecord>()
        records.forEachIndexed { i, rec ->
            val ids = extractIds(rec)
            var rawHex = ""
            for (hk in listOf("raw_hex", "hex", "payload_hex", "data_hex", "body_hex")) {
                val hv = rec.optString(hk, "")
                if (hv.length >= 2) {
                    val b = Redactor.hexToBytes(hv)
                    if (b.isNotEmpty()) {
                        rawHex = Redactor.bytesToHex(b, 4096)
                        rec.put("hex_decoded", ProtobufWireDecoder.decodeGenericBody(b))
                        break
                    }
                }
            }
            val dStr = Redactor.redactText(rec.toString())
            out.add(
                PacketRecord(
                    artifactId, sessionId, i + 1,
                    rec.optString("timestamp", rec.optString("time", "")),
                    rec.optDouble("ts", 0.0),
                    rec.optString("direction", rec.optString("dir", "unknown")),
                    rec.optString("transport", rec.optString("protocol", "JSON_EXPORT")),
                    rec.optString("app_protocol", rec.optString("protocol", "JSON")),
                    rec.optString("src", rec.optString("source", "")),
                    rec.optString("dst", rec.optString("destination", rec.optString("url", ""))),
                    ids[0], ids[1], ids[2], ids[3].ifEmpty { (i + 1).toString() },
                    if (rawHex.isNotEmpty()) rawHex.length / 2 else dStr.length,
                    rawHex, dStr,
                    if (rec.optBoolean("parse_error")) "malformed" else "decoded",
                    "none", dStr.take(6000)
                )
            )
        }
        return out
    }

    fun ingestTxtOrHex(text: String, fileName: String, artifactId: Long, sessionId: Long): List<PacketRecord> {
        val out = mutableListOf<PacketRecord>()
        var idx = 0
        text.lines().forEachIndexed { lineIdx, rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEachIndexed
            val m = hexTokenRegex.find(line) ?: return@forEachIndexed
            val bytes = Redactor.hexToBytes(m.value)
            if (bytes.size < 2) return@forEachIndexed
            idx++
            val decomp = ProtobufWireDecoder.detectAndDecompress(bytes)
            val dec = ProtobufWireDecoder.decodeGenericBody(bytes)
            val sc = svcCmdRegex.find(line)
            val svc = sc?.groupValues?.getOrNull(1) ?: ""
            val cmd = sc?.groupValues?.getOrNull(2) ?: ""
            val obj = JSONObject()
                .put("source_line", lineIdx + 1)
                .put("line_preview", Redactor.redactText(line.take(300)))
                .put("decoded", dec)
            val dStr = obj.toString()
            val fmt = dec.optString("format", "binary")
            val status = when (fmt) {
                "json", "text", "protobuf", "framed_protobuf", "framed_compressed" -> "decoded"
                "protobuf_partial" -> "partial"
                else -> "undecodable"
            }
            out.add(
                PacketRecord(
                    artifactId, sessionId, idx, "", 0.0, "unknown", "HEX_DUMP",
                    "HEX_${fmt.uppercase(Locale.US)}", "$fileName:${lineIdx + 1}", "",
                    svc, cmd, "", (lineIdx + 1).toString(), bytes.size,
                    Redactor.bytesToHex(bytes, 4096), dStr, status, decomp.method,
                    Redactor.redactText("$line $dStr").take(6000)
                )
            )
        }
        return out
    }
}
