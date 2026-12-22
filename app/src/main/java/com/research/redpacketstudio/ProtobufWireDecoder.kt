package com.research.redpacketstudio

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream

object ProtobufWireDecoder {

    data class DecompResult(val method: String, val data: ByteArray)

    fun detectAndDecompress(data: ByteArray): DecompResult {
        if (data.size < 2) return DecompResult("none", data)
        val b0 = data[0].toInt() and 0xFF
        val b1 = data[1].toInt() and 0xFF
        if (b0 == 0x1F && b1 == 0x8B) {
            return try {
                val out = GZIPInputStream(ByteArrayInputStream(data)).use { it.readBytes() }
                DecompResult("gzip", out)
            } catch (_: Exception) {
                DecompResult("gzip_malformed", data)
            }
        }
        if (b0 == 0x78 && (b1 == 0x01 || b1 == 0x5E || b1 == 0x9C || b1 == 0xDA)) {
            return try {
                val out = InflaterInputStream(ByteArrayInputStream(data)).use { it.readBytes() }
                DecompResult("zlib", out)
            } catch (_: Exception) {
                DecompResult("zlib_malformed", data)
            }
        }
        return DecompResult("none", data)
    }

    private fun readVarint(buf: ByteArray, start: Int): Pair<Long, Int>? {
        var pos = start
        var result = 0L
        var shift = 0
        while (pos < buf.size) {
            val b = buf[pos].toInt() and 0xFF
            pos++
            result = result or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) return Pair(result, pos)
            shift += 7
            if (shift > 64) return null
        }
        return null
    }

    private fun tryPackedVarints(buf: ByteArray): JSONArray? {
        if (buf.isEmpty() || buf.size > 2048) return null
        var pos = 0
        val arr = JSONArray()
        while (pos < buf.size) {
            val res = readVarint(buf, pos) ?: return null
            arr.put(res.first)
            pos = res.second
        }
        return if (arr.length() >= 2) arr else null
    }

    fun tryPrintableUtf8(buf: ByteArray): String? {
        if (buf.isEmpty()) return ""
        val s = String(buf, StandardCharsets.UTF_8)
        if (s.contains('\uFFFD')) return null
        var printable = 0
        for (ch in s) {
            if (ch == '\n' || ch == '\r' || ch == '\t' || (ch.code in 32..126) || ch.code >= 160) {
                printable++
            }
        }
        return if (printable.toDouble() / s.length.coerceAtLeast(1) >= 0.90) {
            Redactor.redactText(s)
        } else null
    }

    fun extractAsciiStrings(buf: ByteArray, minLen: Int = 4, maxStrings: Int = 25): JSONArray {
        val arr = JSONArray()
        val sb = StringBuilder()
        for (b in buf) {
            val c = b.toInt() and 0xFF
            if (c in 32..126) {
                sb.append(c.toChar())
            } else {
                if (sb.length >= minLen) {
                    arr.put(Redactor.redactText(sb.toString().take(160)))
                    if (arr.length() >= maxStrings) return arr
                }
                sb.setLength(0)
            }
        }
        if (sb.length >= minLen && arr.length() < maxStrings) {
            arr.put(Redactor.redactText(sb.toString().take(160)))
        }
        return arr
    }

    fun decodeWire(buf: ByteArray, depth: Int = 0, maxDepth: Int = 5): JSONObject {
        var pos = 0
        val fields = JSONArray()
        val errors = JSONArray()
        val n = buf.size

        while (pos < n) {
            val startPos = pos
            val tagPair = readVarint(buf, pos)
            if (tagPair == null) {
                errors.put("truncated_tag@$startPos")
                break
            }
            val tag = tagPair.first
            pos = tagPair.second
            val fieldNum = (tag ushr 3).toInt()
            val wireType = (tag and 0x07L).toInt()

            if (fieldNum <= 0 || fieldNum > 536870911 || wireType !in listOf(0, 1, 2, 5)) {
                errors.put("invalid_tag@$startPos:fn=$fieldNum,wt=$wireType")
                break
            }

            val entry = JSONObject()
            entry.put("field", fieldNum)
            entry.put("wire_type", wireType)

            when (wireType) {
                0 -> {
                    val v = readVarint(buf, pos)
                    if (v == null) {
                        errors.put("truncated_varint@$startPos")
                        break
                    }
                    pos = v.second
                    val rawVal = v.first
                    val zigzag = (rawVal ushr 1) xor -(rawVal and 1L)
                    entry.put("value", rawVal)
                    if (zigzag != rawVal) entry.put("sint_zigzag", zigzag)
                }
                1 -> {
                    if (pos + 8 > n) {
                        errors.put("truncated_fixed64@$startPos")
                        break
                    }
                    val bb = ByteBuffer.wrap(buf, pos, 8).order(ByteOrder.LITTLE_ENDIAN)
                    val lVal = bb.long
                    val dVal = java.lang.Double.longBitsToDouble(lVal)
                    entry.put("fixed64", lVal)
                    if (!dVal.isNaN() && !dVal.isInfinite()) entry.put("double", dVal)
                    entry.put("hex", Redactor.bytesToHex(buf.copyOfRange(pos, pos + 8), 8))
                    pos += 8
                }
                5 -> {
                    if (pos + 4 > n) {
                        errors.put("truncated_fixed32@$startPos")
                        break
                    }
                    val bb = ByteBuffer.wrap(buf, pos, 4).order(ByteOrder.LITTLE_ENDIAN)
                    val iVal = bb.int
                    val fVal = java.lang.Float.intBitsToFloat(iVal)
                    entry.put("fixed32", iVal)
                    if (!fVal.isNaN() && !fVal.isInfinite()) entry.put("float", fVal.toDouble())
                    entry.put("hex", Redactor.bytesToHex(buf.copyOfRange(pos, pos + 4), 4))
                    pos += 4
                }
                2 -> {
                    val lenPair = readVarint(buf, pos)
                    if (lenPair == null) {
                        errors.put("truncated_len@$startPos")
                        break
                    }
                    val len = lenPair.first.toInt()
                    pos = lenPair.second
                    if (len < 0 || pos + len > n) {
                        errors.put("truncated_len_delim@$startPos:len=$len")
                        break
                    }
                    var chunk = buf.copyOfRange(pos, pos + len)
                    pos += len
                    entry.put("length", len)

                    val decomp = detectAndDecompress(chunk)
                    if (decomp.method == "gzip" || decomp.method == "zlib") {
                        entry.put("compression", decomp.method)
                        chunk = decomp.data
                    }

                    val utf8 = tryPrintableUtf8(chunk)
                    if (!utf8.isNullOrEmpty()) {
                        entry.put("utf8", utf8)
                        val trimmed = utf8.trim()
                        if (trimmed.startsWith("{")) {
                            try { entry.put("json", JSONObject(trimmed)) } catch (_: Exception) {}
                        } else if (trimmed.startsWith("[")) {
                            try { entry.put("json", JSONArray(trimmed)) } catch (_: Exception) {}
                        }
                    }

                    if (depth < maxDepth && chunk.size >= 2) {
                        val nested = decodeWire(chunk, depth + 1, maxDepth)
                        if (nested.optBoolean("complete") && nested.getJSONArray("fields").length() > 0) {
                            entry.put("nested_message", nested.getJSONArray("fields"))
                        }
                    }

                    if (!entry.has("utf8") && !entry.has("nested_message")) {
                        val packed = tryPackedVarints(chunk)
                        if (packed != null) entry.put("packed_varints", packed)
                    }
                    entry.put("raw_hex", Redactor.bytesToHex(chunk, 256))
                }
            }
            fields.put(entry)
        }

        val complete = (pos == n) && (fields.length() > 0) && (errors.length() == 0)
        return JSONObject().apply {
            put("complete", complete)
            put("bytes_consumed", pos)
            put("total_bytes", n)
            put("fields", fields)
            put("errors", errors)
            if (pos < n) put("trailing_hex", Redactor.bytesToHex(buf.copyOfRange(pos, minOf(n, pos + 128)), 128))
        }
    }

    /**
     * Scans common custom binary header offsets for embedded gzip/zlib, JSON, or Protobuf payloads
     * (useful for custom TCP/UDP/KCP app frames with fixed binary headers).
     */
    fun scanEmbeddedPayloads(data: ByteArray): JSONObject? {
        if (data.size < 6) return null
        val offsets = listOf(2, 4, 6, 8, 10, 12, 16, 20, 24, 28, 32, 35)
        for (off in offsets) {
            if (off >= data.size - 2) break
            val slice = data.copyOfRange(off, data.size)
            val decomp = detectAndDecompress(slice)
            if (decomp.method == "gzip" || decomp.method == "zlib") {
                return JSONObject().apply {
                    put("format", "framed_compressed")
                    put("header_offset", off)
                    put("header_hex", Redactor.bytesToHex(data.copyOfRange(0, off), off))
                    put("compression", decomp.method)
                    put("inner", decodeGenericBody(decomp.data))
                }
            }
            val pb = decodeWire(slice)
            if (pb.optBoolean("complete") && pb.getJSONArray("fields").length() >= 2) {
                return JSONObject().apply {
                    put("format", "framed_protobuf")
                    put("header_offset", off)
                    put("header_hex", Redactor.bytesToHex(data.copyOfRange(0, off), off))
                    put("compression", "none")
                    put("protobuf", pb)
                }
            }
        }
        return null
    }

    fun decodeGenericBody(payload: ByteArray): JSONObject {
        if (payload.isEmpty()) return JSONObject().put("format", "empty")
        val decomp = detectAndDecompress(payload)
        val data = decomp.data
        val text = tryPrintableUtf8(data)
        if (text != null) {
            val trimmed = text.trim()
            if (trimmed.startsWith("{")) {
                try {
                    return JSONObject()
                        .put("format", "json")
                        .put("compression", decomp.method)
                        .put("data", JSONObject(trimmed))
                } catch (_: Exception) {}
            } else if (trimmed.startsWith("[")) {
                try {
                    return JSONObject()
                        .put("format", "json")
                        .put("compression", decomp.method)
                        .put("data", JSONArray(trimmed))
                } catch (_: Exception) {}
            }
            return JSONObject()
                .put("format", "text")
                .put("compression", decomp.method)
                .put("text", text.take(4000))
        }

        val pb = decodeWire(data)
        if (pb.optBoolean("complete")) {
            return JSONObject()
                .put("format", "protobuf")
                .put("compression", decomp.method)
                .put("protobuf", pb)
        }
        val framed = scanEmbeddedPayloads(data)
        if (framed != null) return framed

        if (pb.getJSONArray("fields").length() > 0) {
            return JSONObject()
                .put("format", "protobuf_partial")
                .put("compression", decomp.method)
                .put("protobuf", pb)
                .put("ascii_strings", extractAsciiStrings(data))
        }
        return JSONObject()
            .put("format", "binary")
            .put("compression", decomp.method)
            .put("ascii_strings", extractAsciiStrings(data))
            .put("preview_hex", Redactor.bytesToHex(data, 128))
    }
}
