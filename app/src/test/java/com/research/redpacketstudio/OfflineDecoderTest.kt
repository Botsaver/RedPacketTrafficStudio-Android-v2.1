package com.research.redpacketstudio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.Deflater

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
    fun testKcpStreamModeAndRawDeflateSettlement() {
        val hdrPb = Redactor.hexToBytes("08f8fcaa890110e90718022098f98c6070dab6e505800104")

        fun varint(v: Long): ByteArray {
            val out = ByteArrayOutputStream()
            var x = v
            while (true) {
                if ((x and 0x7FL.inv()) == 0L) { out.write(x.toInt()); break }
                out.write(((x and 0x7FL) or 0x80L).toInt())
                x = x ushr 7
            }
            return out.toByteArray()
        }
        fun fieldVarint(fn: Int, v: Long): ByteArray = varint(((fn shl 3) or 0).toLong()) + varint(v)
        fun fieldBytes(fn: Int, b: ByteArray): ByteArray = varint(((fn shl 3) or 2).toLong()) + varint(b.size.toLong()) + b

        val p1 = fieldVarint(1, 295978801L) + fieldVarint(2, 521L)
        val p2 = fieldVarint(1, 288013944L) + fieldVarint(2, 8L)
        val f30 = fieldBytes(1, p1) + fieldBytes(1, p2) + fieldVarint(2, 297587814L)
        val f2 = fieldVarint(1, 29L) + fieldVarint(2, 110431L) + fieldBytes(30, f30)
        val plainBody = fieldBytes(2, f2)

        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        deflater.setInput(plainBody)
        deflater.finish()
        val compBuf = ByteArray(1024)
        val compLen = deflater.deflate(compBuf)
        deflater.end()
        val compBody = ByteArray(4 + compLen)
        compBody[0] = (compLen and 0xFF).toByte()
        compBody[1] = ((compLen ushr 8) and 0xFF).toByte()
        System.arraycopy(compBuf, 0, compBody, 4, compLen)

        val frameLen = 4 + hdrPb.size + compBody.size
        val env = ByteArray(4 + frameLen)
        env[0] = (frameLen and 0xFF).toByte()
        env[1] = ((frameLen ushr 8) and 0xFF).toByte()
        env[4] = (hdrPb.size and 0xFF).toByte()
        System.arraycopy(hdrPb, 0, env, 8, hdrPb.size)
        System.arraycopy(compBody, 0, env, 8 + hdrPb.size, compBody.size)

        val split = env.size / 2
        val part1 = env.copyOfRange(0, split)
        val part2 = env.copyOfRange(split, env.size)

        fun kcpSeg(sn: Int, payload: ByteArray): ByteArray {
            val out = ByteArray(24 + payload.size)
            out[0] = 0xA6.toByte(); out[1] = 0x22; out[2] = 0x0F; out[3] = 0x65
            out[4] = 81.toByte()
            out[5] = 0.toByte()
            out[12] = (sn and 0xFF).toByte()
            out[20] = (payload.size and 0xFF).toByte()
            System.arraycopy(payload, 0, out, 24, payload.size)
            return out
        }

        val reasm = KcpReassembler()
        val s1 = KcpReassembler.parseAllKcpSegments(kcpSeg(386, part1))
        val s2 = KcpReassembler.parseAllKcpSegments(kcpSeg(387, part2))
        assertEquals(0, reasm.feedPushSegment("inbound", s1[0], "172.65.178.124:11000").size)
        val msgs = reasm.feedPushSegment("inbound", s2[0], "172.65.178.124:11000")
        assertEquals(1, msgs.size)
        assertEquals("raw_deflate", msgs[0].compression)
        assertEquals("1001", msgs[0].serviceId)
        assertEquals("2", msgs[0].commandId)
        val settle = msgs[0].decodedJson.optJSONObject("red_packet_settlement")
        assertNotNull(settle)
        assertEquals(8L, settle!!.getLong("my_gold"))
        assertEquals(2, settle.getInt("my_rank"))
        assertEquals(529L, settle.getLong("total_gold_pool"))
        assertEquals(295978801L, settle.getJSONArray("top_winners").getJSONObject(0).getLong("uid"))
        assertEquals(2, settle.getJSONArray("all_participants").length())
    }

    @Test
    fun testAnyPortTcpEnvelopeDecode() {
        val hdrPb = Redactor.hexToBytes("08e807102818652002")
        val bodyPb = Redactor.hexToBytes("120a7265645f7061636b6574")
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

    @Test
    fun testClaimCmd41DecodedBodyTree() {
        val rawFrame = Redactor.hexToBytes("700000002800000008f8fcaa8901100218292093012a02656e70cdfdee058001358801019001079a0106362e31302e3640000000ca023d087f123939a503df02b105a107dc08f40ed211bc13a717b418c21ce31e93208921fe24ce2b8d2ce72ec432f433c736cf37be3a943c933ebf42d245ef3f")
        val kcp = ByteArray(24 + rawFrame.size)
        kcp[0] = 0xA6.toByte(); kcp[1] = 0x22; kcp[2] = 0x0F; kcp[3] = 0x65
        kcp[4] = 81.toByte(); kcp[5] = 0.toByte(); kcp[12] = 1.toByte()
        kcp[20] = (rawFrame.size and 0xFF).toByte()
        System.arraycopy(rawFrame, 0, kcp, 24, rawFrame.size)

        val reasm = KcpReassembler()
        val segs = KcpReassembler.parseAllKcpSegments(kcp)
        val msgs = reasm.feedPushSegment("outbound", segs[0], "172.65.178.124:11000")
        assertEquals(1, msgs.size)
        assertEquals("2", msgs[0].serviceId)
        assertEquals("41", msgs[0].commandId)
        val dj = msgs[0].decodedJson
        val claim = dj.optJSONObject("red_packet_claim")
        assertNotNull(claim)
        assertEquals(127L, claim!!.getLong("f1_flag"))
        assertEquals(29, claim.getInt("tapped_count"))
        val bt = dj.optJSONObject("body_tree")
        assertNotNull(bt)
        val f41 = bt!!.optJSONObject("f41")
        assertNotNull(f41)
        assertEquals(127L, f41!!.getLong("f1"))
        val f2Obj = f41.optJSONObject("f2")
        assertNotNull(f2Obj)
        assertEquals(29, f2Obj!!.getInt("count"))
    }

}
