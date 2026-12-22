package com.research.redpacketstudio

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

object Redactor {
    private val sensitiveKeys = setOf(
        "authorization", "cookie", "set-cookie", "x-auth-token", "x-token",
        "token", "session", "sessionid", "x-session-id", "access-token",
        "refresh-token", "password", "passwd", "secret", "api-key", "x-api-key"
    )

    private val tokenRegex = Regex(
        "(?i)(bearer\\s+[A-Za-z0-9\\-._~+/]+=*|(?:token|cookie|session|auth|secret|password)[\"']?\\s*[:=]\\s*[\"']?[A-Za-z0-9\\-._~+/=]{8,})"
    )

    fun redactText(input: String?): String {
        if (input.isNullOrEmpty()) return ""
        return tokenRegex.replace(input, "[REDACTED_CREDENTIAL]")
    }

    fun redactHeader(name: String, value: String): String {
        return if (sensitiveKeys.contains(name.lowercase().trim())) "[REDACTED]" else redactText(value)
    }

    fun sha256(bytes: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    fun bytesToHex(bytes: ByteArray, maxBytes: Int = 4096): String {
        val len = minOf(bytes.size, maxBytes)
        val sb = StringBuilder(len * 2)
        for (i in 0 until len) {
            sb.append(String.format("%02x", bytes[i].toInt() and 0xFF))
        }
        return sb.toString()
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(Regex("[^0-9a-fA-F]"), "")
        if (clean.length < 2 || clean.length % 2 != 0) return ByteArray(0)
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    fun decodeBase64Pure(input: String): ByteArray {
        val table = IntArray(128) { -1 }
        val chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for (i in chars.indices) table[chars[i].code] = i
        val clean = input.replace(Regex("\\s+"), "")
        val out = ByteArrayOutputStream()
        var buf = 0
        var bits = 0
        for (ch in clean) {
            if (ch == '=') break
            val code = ch.code
            if (code >= 128) continue
            val v = table[code]
            if (v < 0) continue
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((buf shr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }
}
