package com.research.redpacketstudio

import java.net.InetAddress

object IpPacketBuilder {

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    fun u16be(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    fun u32be(b: ByteArray, o: Int): Long =
        ((b[o].toLong() and 0xFF) shl 24) or
            ((b[o + 1].toLong() and 0xFF) shl 16) or
            ((b[o + 2].toLong() and 0xFF) shl 8) or
            (b[o + 3].toLong() and 0xFF)

    private fun putU16(b: ByteArray, o: Int, v: Int) {
        b[o] = ((v ushr 8) and 0xFF).toByte()
        b[o + 1] = (v and 0xFF).toByte()
    }

    private fun putU32(b: ByteArray, o: Int, v: Long) {
        b[o] = ((v ushr 24) and 0xFF).toByte()
        b[o + 1] = ((v ushr 16) and 0xFF).toByte()
        b[o + 2] = ((v ushr 8) and 0xFF).toByte()
        b[o + 3] = (v and 0xFF).toByte()
    }

    private fun checksum(buf: ByteArray, off: Int, len: Int, initSum: Long = 0L): Int {
        var sum = initSum
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun pseudoHeaderSum(srcIp: ByteArray, dstIp: ByteArray, proto: Int, l4Len: Int): Long {
        var sum = 0L
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += (proto and 0xFF).toLong()
        sum += (l4Len and 0xFFFF).toLong()
        return sum
    }

    fun buildIpv4Udp(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[1] = 0
        putU16(pkt, 2, totalLen)
        putU16(pkt, 4, (System.nanoTime() and 0xFFFF).toInt())
        putU16(pkt, 6, 0x4000)
        pkt[8] = 64.toByte()
        pkt[9] = 17.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        putU16(pkt, 10, checksum(pkt, 0, 20))

        putU16(pkt, 20, srcPort)
        putU16(pkt, 22, dstPort)
        putU16(pkt, 24, udpLen)
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        val pSum = pseudoHeaderSum(srcIp, dstIp, 17, udpLen)
        val udpCsum = checksum(pkt, 20, udpLen, pSum)
        putU16(pkt, 26, if (udpCsum == 0) 0xFFFF else udpCsum)
        return pkt
    }

    fun buildIpv4Tcp(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        window: Int = 65535,
        payload: ByteArray = ByteArray(0),
        mssOption: Int = 0
    ): ByteArray {
        val tcpHeaderLen = if (mssOption > 0) 24 else 20
        val tcpLen = tcpHeaderLen + payload.size
        val totalLen = 20 + tcpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        putU16(pkt, 2, totalLen)
        putU16(pkt, 4, (System.nanoTime() and 0xFFFF).toInt())
        putU16(pkt, 6, 0x4000)
        pkt[8] = 64.toByte()
        pkt[9] = 6.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        putU16(pkt, 10, checksum(pkt, 0, 20))

        putU16(pkt, 20, srcPort)
        putU16(pkt, 22, dstPort)
        putU32(pkt, 24, seqNum and 0xFFFFFFFFL)
        putU32(pkt, 28, ackNum and 0xFFFFFFFFL)
        pkt[32] = ((tcpHeaderLen / 4) shl 4).toByte()
        pkt[33] = (flags and 0x3F).toByte()
        putU16(pkt, 34, window.coerceIn(0, 65535))
        if (mssOption > 0) {
            pkt[40] = 2
            pkt[41] = 4
            putU16(pkt, 42, mssOption)
        }
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, pkt, 20 + tcpHeaderLen, payload.size)
        }
        val pSum = pseudoHeaderSum(srcIp, dstIp, 6, tcpLen)
        putU16(pkt, 36, checksum(pkt, 20, tcpLen, pSum))
        return pkt
    }

    fun ipBytesToString(ip: ByteArray): String =
        InetAddress.getByAddress(ip).hostAddress ?: "0.0.0.0"
}
