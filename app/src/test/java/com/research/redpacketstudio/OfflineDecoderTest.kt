package com.research.redpacketstudio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineDecoderTest {

    @Test
    fun testProtobufWireDecode() {
        val bytes = Redactor.hexToBytes("08904e120f7265645f7061636b65745f64726f70180a")
        val res = ProtobufWireDecoder.decodeWire(bytes)
        assertTrue(res.getBoolean("complete"))
        val fields = res.getJSONArray("fields")
        assertEquals(3, fields.length())
        assertEquals(10000L, fields.getJSONObject(0).getLong("value"))
        assertEquals("red_packet_drop", fields.getJSONObject(1).getString("utf8"))
        assertEquals(10L, fields.getJSONObject(2).getLong("value"))
    }

    @Test
    fun testCredentialRedaction() {
        val redacted = Redactor.redactText("Authorization: Bearer abcdef1234567890 token=supersecret999")
        assertTrue(redacted.contains("[REDACTED_CREDENTIAL]"))
        assertEquals("[REDACTED]", Redactor.redactHeader("Authorization", "Bearer xyz"))
    }

    @Test
    fun testHttpAndJsonDecoding() {
        val raw = "POST /v1/redpacket/claim HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer secret123\r\n\r\n{\"event\":\"claim\"}".toByteArray()
        val parsed = PacketDecoders.parseHttp(raw)!!
        assertEquals("POST", parsed.getString("method"))
        assertEquals("[REDACTED]", parsed.getJSONObject("headers").getString("Authorization"))
        assertEquals("json", parsed.getJSONObject("body").getString("format"))
    }

    @Test
    fun testHexDumpIngestion() {
        val txt = "svc=40 cmd=102 08904e120f7265645f7061636b65745f64726f70180a"
        val pkts = PacketDecoders.ingestTxtOrHex(txt, "sample.txt", 1L, 1L)
        assertEquals(1, pkts.size)
        assertEquals("40", pkts[0].serviceId)
        assertEquals("102", pkts[0].commandId)
        assertEquals("decoded", pkts[0].decoderStatus)
    }

    @Test
    fun testIpv4UdpAndTcpPacketBuilders() {
        val src = byteArrayOf(10, 8, 0, 2)
        val dst = byteArrayOf(8, 8, 8, 8)
        val udp = IpPacketBuilder.buildIpv4Udp(src, 50000, dst, 53, byteArrayOf(1, 2, 3, 4))
        assertEquals(32, udp.size)
        assertEquals(17, udp[9].toInt() and 0xFF)

        val tcp = IpPacketBuilder.buildIpv4Tcp(src, 50001, dst, 443, 100L, 200L, IpPacketBuilder.TCP_SYN or IpPacketBuilder.TCP_ACK, mssOption = 1360)
        assertEquals(44, tcp.size)
        assertEquals(6, tcp[9].toInt() and 0xFF)
    }

    @Test
    fun testKcpMultiSegmentAndReassembly() {
        // Build a fragmented KCP message (frg=1 then frg=0) carrying a [frame_len][hdr_len][HeaderPB][BodyPB] envelope
        val hdrPb = Redactor.hexToBytes("08e807101a18052009") // f1=1000, f2=26 (SVC), f3=5 (CMD), f4=9 (SEQ)
        val bodyPb = Redactor.hexToBytes("08904e120f7265645f7061636b65745f64726f70") // f1=10000, f2="red_packet_drop"
        val frameLen = 4 + hdrPb.size + bodyPb.size
        val env = ByteArray(4 + frameLen)
        env[0] = (frameLen and 0xFF).toByte()
        env[4] = (hdrPb.size and 0xFF).toByte()
        System.arraycopy(hdrPb, 0, env, 8, hdrPb.size)
        System.arraycopy(bodyPb, 0, env, 8 + hdrPb.size, bodyPb.size)

        val split = env.size / 2
        val part1 = env.copyOfRange(0, split)
        val part2 = env.copyOfRange(split, env.size)

        fun kcpSeg(cmd: Int, frg: Int, sn: Int, payload: ByteArray): ByteArray {
            val out = ByteArray(24 + payload.size)
            out[0] = 0x3E; out[1] = 0x1B; out[2] = 0xC6.toByte(); out[3] = 0xA9.toByte()
            out[4] = cmd.toByte()
            out[5] = frg.toByte()
            out[12] = (sn and 0xFF).toByte()
            out[20] = (payload.size and 0xFF).toByte()
            System.arraycopy(payload, 0, out, 24, payload.size)
            return out
        }

        // Pack ACK + Frag 1 in one UDP datagram, then Frag 0 in second datagram
        val ack = kcpSeg(82, 0, 1, ByteArray(0))
        val f1 = kcpSeg(81, 1, 10, part1)
        val udp1 = ack + f1
        val segs1 = KcpReassembler.parseAllKcpSegments(udp1)
        assertEquals(2, segs1.size)

        val reasm = KcpReassembler()
        assertEquals(0, reasm.feedPushSegment("inbound", segs1[1]).size)

        val f2 = kcpSeg(81, 0, 11, part2)
        val segs2 = KcpReassembler.parseAllKcpSegments(f2)
        val msgs = reasm.feedPushSegment("inbound", segs2[0])
        assertEquals(1, msgs.size)
        assertEquals("26", msgs[0].serviceId)
        assertEquals("5", msgs[0].commandId)
        assertEquals("9", msgs[0].seqNum)
        assertTrue(msgs[0].extractedStrings.toString().contains("red_packet_drop"))
    }


    @Test
    fun testAnyPortTcpEnvelopeDecode() {
        val hdrPb = Redactor.hexToBytes("08e807102818652002") // f1=1000, f2=40, f3=101, f4=2
        val bodyPb = Redactor.hexToBytes("120a7265645f7061636b6574") // f2="red_packet"
        val frameLen = 4 + hdrPb.size + bodyPb.size
        val env = ByteArray(4 + frameLen)
        env[0] = (frameLen and 0xFF).toByte()
        env[4] = (hdrPb.size and 0xFF).toByte()
        System.arraycopy(hdrPb, 0, env, 8, hdrPb.size)
        System.arraycopy(bodyPb, 0, env, 8 + hdrPb.size, bodyPb.size)

        val rec = PacketDecoders.decodeLiveTransportPayload(
            1L, 1L, 1, 1700000000000L, "inbound", "TCP",
            "140.245.29.43:8000", "10.8.0.2:55000", 8000, 55000, "1", env
        )
        assertEquals("TCP_ENVELOPE_PB", rec.appProtocol)
        assertEquals("40", rec.serviceId)
        assertEquals("101", rec.commandId)
        assertEquals("decoded", rec.decoderStatus)
    }

}
