package com.research.redpacketstudio

import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.ZipInputStream

data class ApkEntryRecord(
    val artifactId: Long,
    val internalPath: String,
    val category: String,
    val lineNum: Int,
    val symbol: String,
    val snippet: String
)

data class CatalogueHit(
    val sourceRef: String,
    val protocol: String,
    val serviceId: String,
    val commandId: String,
    val eventId: String,
    val endpoint: String,
    val label: String,
    val confidence: String,
    val notes: String
)

object ApkResourceIndexer {

    private val researchTerms = Regex(
        "(?i)(red[_\\s-]?packet|hong[_\\s-]?bao|packet[_\\s-]?rain|countdown|claim|grab|reward|balance|leaderboard|room[_\\s-]?notif|drop|lucky[_\\s-]?bag|bonus|welfare)"
    )
    private val protoMarker = Regex(
        "(?i)(google\\.protobuf|MessageLite|WireFormat|CodedInputStream|protobuf|\\.proto\\b|proto3|proto2)"
    )
    private val endpointRegex = Regex(
        "(?i)((?:https?|wss?)://[A-Za-z0-9.\\-:_/?&=%]+|/[a-z0-9_\\-/]*(?:red|packet|rain|claim|gift|room|reward)[a-z0-9_\\-/]*)"
    )
    private val pyMappingRegex = Regex(
        "(?i)(?:SVC|SERVICE|CMD|COMMAND|EVENT|MSG|OP)[A-Z0-9_]*\\s*=\\s*(0x[0-9a-fA-F]+|\\d+|['\"][^'\"]+['\"])"
    )
    private val classMethodRegex = Regex("(?:class|interface|function|def)\\s+([A-Za-z_][A-Za-z0-9_]{2,})")

    private fun u16le(b: ByteArray, o: Int): Int = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)
    private fun u32le(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
            ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)

    fun parseAxmlStringPool(data: ByteArray): List<String> {
        if (data.size < 36) return emptyList()
        val chunkType = u16le(data, 0)
        val hdrSize = u16le(data, 2)
        if (chunkType != 0x0003) return emptyList()
        val spOff = hdrSize
        if (spOff + 28 > data.size) return emptyList()
        val spType = u16le(data, spOff)
        val spHdrSize = u16le(data, spOff + 2)
        val strCount = u32le(data, spOff + 8)
        val flags = u32le(data, spOff + 16)
        val stringsStart = u32le(data, spOff + 20)
        if (spType != 0x0001) return emptyList()
        val isUtf8 = (flags and (1 shl 8)) != 0
        val offsetsBase = spOff + spHdrSize
        val stringsBase = spOff + stringsStart
        val out = mutableListOf<String>()
        val limit = minOf(strCount, 12000)

        for (i in 0 until limit) {
            if (offsetsBase + (i + 1) * 4 > data.size) break
            val rel = u32le(data, offsetsBase + i * 4)
            var pos = stringsBase + rel
            if (pos < 0 || pos >= data.size) continue
            try {
                val s = if (isUtf8) {
                    pos += if ((data[pos].toInt() and 0x80) != 0) 2 else 1
                    if (pos >= data.size) continue
                    val byteLen = if ((data[pos].toInt() and 0x80) != 0) {
                        if (pos + 1 >= data.size) continue
                        val len = ((data[pos].toInt() and 0x7F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                        pos += 2
                        len
                    } else {
                        val len = data[pos].toInt() and 0xFF
                        pos += 1
                        len
                    }
                    if (pos + byteLen > data.size) continue
                    String(data, pos, byteLen, StandardCharsets.UTF_8)
                } else {
                    if (pos + 2 > data.size) continue
                    var charLen = u16le(data, pos)
                    pos += 2
                    if ((charLen and 0x8000) != 0) {
                        if (pos + 2 > data.size) continue
                        charLen = ((charLen and 0x7FFF) shl 16) or u16le(data, pos)
                        pos += 2
                    }
                    val byteLen = charLen * 2
                    if (pos + byteLen > data.size) continue
                    String(data, pos, byteLen, StandardCharsets.UTF_16LE)
                }
                if (s.isNotBlank()) out.add(Redactor.redactText(s))
            } catch (_: Exception) {}
        }
        return out
    }

    private fun scanTextLines(artifactId: Long, internalPath: String, text: String, maxHits: Int = 250): List<ApkEntryRecord> {
        val hits = mutableListOf<ApkEntryRecord>()
        text.lines().forEachIndexed { idx, line ->
            if (hits.size >= maxHits) return@forEachIndexed
            val lineNo = idx + 1
            val km = researchTerms.find(line)
            if (km != null) {
                hits.add(ApkEntryRecord(artifactId, internalPath, "keyword_hit", lineNo, km.value, Redactor.redactText(line.trim().take(280))))
                return@forEachIndexed
            }
            val pm = protoMarker.find(line)
            if (pm != null) {
                hits.add(ApkEntryRecord(artifactId, internalPath, "protobuf_ref", lineNo, pm.value, Redactor.redactText(line.trim().take(280))))
                return@forEachIndexed
            }
            val em = endpointRegex.find(line)
            if (em != null) {
                hits.add(ApkEntryRecord(artifactId, internalPath, "endpoint_ref", lineNo, em.value.take(120), Redactor.redactText(line.trim().take(280))))
                return@forEachIndexed
            }
            if (hits.size < maxHits / 2) {
                val cm = classMethodRegex.find(line)
                if (cm != null) {
                    hits.add(ApkEntryRecord(artifactId, internalPath, "symbol_ref", lineNo, cm.groupValues[1], Redactor.redactText(line.trim().take(200))))
                }
            }
        }
        return hits
    }

    fun indexApkBytes(apkBytes: ByteArray, artifactId: Long): Pair<List<ApkEntryRecord>, JSONObject> {
        val entries = mutableListOf<ApkEntryRecord>()
        var totalFiles = 0
        var jsFiles = 0
        var manifestStrings = 0
        var keywordHits = 0
        var protoRefs = 0
        val textExts = setOf(".js", ".json", ".xml", ".txt", ".proto", ".smali", ".java", ".kt", ".properties", ".html")

        ZipInputStream(ByteArrayInputStream(apkBytes)).use { zis ->
            var ze = zis.nextEntry
            while (ze != null) {
                totalFiles++
                val name = ze.name
                val dot = name.lastIndexOf('.')
                val ext = if (dot >= 0) name.substring(dot).lowercase(Locale.US) else ""
                if (entries.size < 15000) {
                    entries.add(ApkEntryRecord(artifactId, name, "file_inventory", 0, ext.ifEmpty { "file" }, "size=${ze.size}"))
                }
                if (!ze.isDirectory) {
                    if (name == "AndroidManifest.xml") {
                        val raw = zis.readBytes()
                        val mStrings = parseAxmlStringPool(raw)
                        manifestStrings = mStrings.size
                        mStrings.take(1000).forEachIndexed { idx, s ->
                            entries.add(ApkEntryRecord(artifactId, name, "manifest_string", idx + 1, "AXML", s.take(280)))
                        }
                    } else if (ext in textExts && (ze.size <= 6 * 1024 * 1024)) {
                        if (ext == ".js") jsFiles++
                        val raw = zis.readBytes()
                        if (ext == ".xml" && raw.size >= 4 && raw[0] == 0x03.toByte() && raw[1] == 0x00.toByte()) {
                            parseAxmlStringPool(raw).take(400).forEachIndexed { idx, s ->
                                if (researchTerms.containsMatchIn(s)) {
                                    keywordHits++
                                    entries.add(ApkEntryRecord(artifactId, name, "keyword_hit", idx + 1, "AXML", s.take(280)))
                                }
                            }
                        } else if (raw.size <= 6 * 1024 * 1024) {
                            val text = String(raw, StandardCharsets.UTF_8)
                            val hits = scanTextLines(artifactId, name, text)
                            for (h in hits) {
                                if (h.category == "keyword_hit") keywordHits++
                                if (h.category == "protobuf_ref") protoRefs++
                            }
                            entries.addAll(hits)
                        }
                    }
                }
                zis.closeEntry()
                ze = zis.nextEntry
            }
        }
        val summary = JSONObject().apply {
            put("total_files", totalFiles)
            put("js_files", jsFiles)
            put("manifest_strings", manifestStrings)
            put("keyword_hits", keywordHits)
            put("proto_refs", protoRefs)
        }
        return Pair(entries, summary)
    }

    fun inspectPythonScript(text: String, fileName: String, artifactId: Long): Pair<List<ApkEntryRecord>, List<CatalogueHit>> {
        val entries = scanTextLines(artifactId, fileName, text, 400).toMutableList()
        val catalogue = mutableListOf<CatalogueHit>()
        text.lines().forEachIndexed { idx, line ->
            val lineNo = idx + 1
            val pm = pyMappingRegex.find(line)
            if (pm != null) {
                val snippet = Redactor.redactText(line.trim().take(240))
                entries.add(ApkEntryRecord(artifactId, fileName, "script_constant", lineNo, pm.value.take(80), snippet))
                val upper = line.uppercase(Locale.US)
                val valStr = pm.groupValues[1].trim('\'', '"')
                catalogue.add(
                    CatalogueHit(
                        sourceRef = "$fileName:$lineNo",
                        protocol = "SCRIPT_DEF",
                        serviceId = if (upper.contains("SVC") || upper.contains("SERVICE")) valStr else "",
                        commandId = if (upper.contains("CMD") || upper.contains("COMMAND") || upper.contains("OP")) valStr else "",
                        eventId = if (upper.contains("EVENT") || upper.contains("MSG")) valStr else "",
                        endpoint = "",
                        label = pm.value.substringBefore("=").trim(),
                        confidence = "observed",
                        notes = snippet
                    )
                )
            }
            val em = endpointRegex.find(line)
            if (em != null) {
                catalogue.add(
                    CatalogueHit(
                        sourceRef = "$fileName:$lineNo",
                        protocol = if (em.value.startsWith("ws", true)) "WEBSOCKET" else "HTTP",
                        serviceId = "", commandId = "", eventId = "",
                        endpoint = em.value.take(180),
                        label = "Discovered endpoint",
                        confidence = "observed",
                        notes = Redactor.redactText(line.trim().take(240))
                    )
                )
            }
        }
        return Pair(entries, catalogue)
    }
}
