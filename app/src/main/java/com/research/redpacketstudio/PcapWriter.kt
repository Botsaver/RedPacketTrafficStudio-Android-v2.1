package com.research.redpacketstudio

import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapWriter(val file: File) {
    private val out: BufferedOutputStream
    @Volatile
    var packetCount: Int = 0
        private set

    init {
        file.parentFile?.mkdirs()
        out = BufferedOutputStream(FileOutputStream(file))
        // Global PCAP Header (little-endian, LinkType 101 = LINKTYPE_RAW IP)
        val hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        hdr.putInt(0xA1B2C3D4.toInt())
        hdr.putShort(2)
        hdr.putShort(4)
        hdr.putInt(0)
        hdr.putInt(0)
        hdr.putInt(65535)
        hdr.putInt(101)
        out.write(hdr.array())
        out.flush()
    }

    @Synchronized
    fun writePacket(ipFrame: ByteArray, epochMillis: Long = System.currentTimeMillis()) {
        val sec = (epochMillis / 1000L).toInt()
        val usec = ((epochMillis % 1000L) * 1000L).toInt()
        val rec = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        rec.putInt(sec)
        rec.putInt(usec)
        rec.putInt(ipFrame.size)
        rec.putInt(ipFrame.size)
        out.write(rec.array())
        out.write(ipFrame)
        packetCount++
        if (packetCount % 25 == 0) out.flush()
    }

    @Synchronized
    fun close() {
        try {
            out.flush()
            out.close()
        } catch (_: Exception) {}
    }
}
