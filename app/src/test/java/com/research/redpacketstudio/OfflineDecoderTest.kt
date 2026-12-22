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
}
