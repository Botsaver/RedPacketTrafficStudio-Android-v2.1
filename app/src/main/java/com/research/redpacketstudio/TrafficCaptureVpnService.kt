package com.research.redpacketstudio

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class TrafficCaptureVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.research.redpacketstudio.START_CAPTURE"
        const val ACTION_STOP = "com.research.redpacketstudio.STOP_CAPTURE"
        const val ACTION_MARK_EVENT = "com.research.redpacketstudio.MARK_EVENT"
        const val EXTRA_TARGET_PACKAGE = "target_package"
        const val EXTRA_SESSION_NAME = "session_name"
        const val EXTRA_MARKER_LABEL = "marker_label"

        private const val CHANNEL_ID = "red_packet_traffic_capture"
        private const val NOTIF_ID = 4041

        val isRunning = AtomicBoolean(false)
        val livePacketCounter = AtomicInteger(0)
        val kcpDecodedCounter = AtomicInteger(0)
        val droppedCounter = AtomicInteger(0)
        val markerCounter = AtomicInteger(0)
        val activeTcpFlows = AtomicInteger(0)
        val activeUdpFlows = AtomicInteger(0)
        @Volatile var currentTargetPkg: String = "com.wejoy.weplay"
        @Volatile var currentSessionName: String = ""
        @Volatile var currentSessionId: Long = 0L
        @Volatile var currentPcapPath: String = ""
        @Volatile var lastStatusNote: String = "Idle"
    }

    private data class UdpSession(
        val key: String,
        val clientIp: ByteArray,
        val clientPort: Int,
        val remoteIp: ByteArray,
        val remotePort: Int,
        val channel: DatagramChannel,
        var lastActive: Long = System.currentTimeMillis()
    )

    private data class TcpSession(
        val key: String,
        val clientIp: ByteArray,
        val clientPort: Int,
        val remoteIp: ByteArray,
        val remotePort: Int,
        val channel: SocketChannel,
        var serverSeq: Long,
        var clientNextSeq: Long,
        var state: String = "SYN_SENT",
        var sniHost: String = "",
        val pendingOut: ArrayDeque<ByteArray> = ArrayDeque(),
        var lastActive: Long = System.currentTimeMillis()
    )

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunOut: FileOutputStream? = null
    private val tunWriteLock = Any()

    private var selector: Selector? = null
    private var pcapWriter: PcapWriter? = null
    private lateinit var db: ResearchDb
    private val kcpReassembler = KcpReassembler()
    private var embeddedRoomWatcher: EmbeddedRoomWatcher? = null

    private val udpSessions = ConcurrentHashMap<String, UdpSession>()
    private val tcpSessions = ConcurrentHashMap<String, TcpSession>()
    private val ipToHostCache = ConcurrentHashMap<String, String>()
    private val dbQueue = LinkedBlockingQueue<PacketRecord>(32768)

    private var sessionId: Long = 0L
    private var artifactId: Long = 0L
    private val pktIndex = AtomicInteger(0)
    private val initialSeqGen = AtomicLong(100000L)

    private var tunThread: Thread? = null
    private var selectorThread: Thread? = null
    private var dbThread: Thread? = null

    override fun onCreate() {
        super.onCreate()
        db = ResearchDb(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopCapture()
                return START_NOT_STICKY
            }
            ACTION_MARK_EVENT -> {
                val label = intent.getStringExtra(EXTRA_MARKER_LABEL)?.ifBlank { "USER_CLICK" } ?: "USER_CLICK"
                recordEventMarker(label)
                return START_STICKY
            }
        }
        val pkg = intent?.getStringExtra(EXTRA_TARGET_PACKAGE)?.trim().orEmpty().ifEmpty { "com.wejoy.weplay" }
        val sess = intent?.getStringExtra(EXTRA_SESSION_NAME)?.trim().orEmpty()
            .ifEmpty { "Live-${pkg.substringAfterLast('.')}-${System.currentTimeMillis() / 1000}" }
        startCapture(pkg, sess)
        return START_NOT_STICKY
    }

    private fun utcNowMs(): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }

    private fun recordEventMarker(label: String) {
        if (!isRunning.get() || sessionId <= 0L || artifactId <= 0L) return
        val idx = pktIndex.incrementAndGet()
        val mNum = markerCounter.incrementAndGet()
        val nowMs = System.currentTimeMillis()
        val j = JSONObject()
            .put("marker", label)
            .put("marker_number", mNum)
            .put("note", "User marked click/event during live capture for lifecycle correlation")
        val rec = PacketRecord(
            artifactId = artifactId,
            sessionId = sessionId,
            packetIndex = idx,
            timestamp = utcNowMs(),
            timestampEpoch = nowMs / 1000.0,
            direction = "marker",
            transport = "EVENT",
            appProtocol = "USER_MARKER",
            src = "user_action",
            dst = label,
            serviceId = "MARKER",
            commandId = label,
            eventId = "MARKER_$mNum",
            seqNum = mNum.toString(),
            payloadSize = 0,
            rawHex = "",
            decodedJson = j.toString(),
            decoderStatus = "decoded",
            compression = "none",
            searchableText = "USER_MARKER $label ${j.toString()}"
        )
        enqueueRecord(rec)
        lastStatusNote = "Marked #$mNum: $label (${livePacketCounter.get()} pkts)"
    }

    private fun startForegroundSafe(targetPkg: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Live Traffic Inspection",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val markRedPacketIntent = PendingIntent.getService(
            this, 2,
            Intent(this, TrafficCaptureVpnService::class.java).apply {
                action = ACTION_MARK_EVENT
                putExtra(EXTRA_MARKER_LABEL, "RED_PACKET_CLICK")
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val markGiftIntent = PendingIntent.getService(
            this, 3,
            Intent(this, TrafficCaptureVpnService::class.java).apply {
                action = ACTION_MARK_EVENT
                putExtra(EXTRA_MARKER_LABEL, "GIFT_OR_MSG")
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, TrafficCaptureVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("Inspecting: $targetPkg")
            .setContentText("Tap Mark buttons below right when clicking Red Packet / Gift")
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentIntent(openIntent)
            .addAction(0, "Mark RedPacket", markRedPacketIntent)
            .addAction(0, "Mark Gift/Msg", markGiftIntent)
            .addAction(0, "Stop", stopIntent)
            .setOngoing(true)
            .build()

        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notif)
            }
        } catch (e: Exception) {
            lastStatusNote = "FGS warning: ${e.message}"
        }
    }

    private fun startCapture(targetPkg: String, sessionName: String) {
        if (isRunning.get()) stopCapture()
        startForegroundSafe(targetPkg)

        try {
            val builder = Builder()
                .setSession("RedPacketTrafficStudio")
                .setMtu(1500)
                .addAddress("10.8.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")

            if (targetPkg == "ALL_APPS") {
                try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                lastStatusNote = "Capturing ALL apps (excluding studio)"
            } else {
                try {
                    builder.addAllowedApplication(targetPkg)
                    lastStatusNote = "Capturing $targetPkg (All TCP + UDP + KCP reassembly)"
                } catch (_: Exception) {
                    try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                    lastStatusNote = "$targetPkg not found; fallback to ALL apps"
                }
            }

            val pfd = builder.establish()
            if (pfd == null) {
                lastStatusNote = "VPN permission not granted"
                android.os.Handler(android.os.Looper.getMainLooper()).post { android.widget.Toast.makeText(this, "VPN permission not granted", android.widget.Toast.LENGTH_LONG).show() }
                stopSelf()
                return
            }
            vpnInterface = pfd
            tunOut = FileOutputStream(pfd.fileDescriptor)
            selector = Selector.open()
            kcpReassembler.clear()

            currentTargetPkg = targetPkg
            currentSessionName = sessionName
            livePacketCounter.set(0)
            kcpDecodedCounter.set(0)
            droppedCounter.set(0)
            markerCounter.set(0)
            pktIndex.set(0)

            val pcapFile = File(getExternalFilesDir(null) ?: filesDir, "${sessionName.replace(Regex("[^A-Za-z0-9._-]"), "_")}.pcap")
            pcapWriter = PcapWriter(pcapFile)
            currentPcapPath = pcapFile.absolutePath

            sessionId = db.getOrCreateSession(sessionName, "Live capture for $targetPkg")
            currentSessionId = sessionId
            artifactId = db.registerArtifact(
                sessionId,
                pcapFile.absolutePath,
                pcapFile.name,
                "live_pcap",
                0L,
                "live-${System.currentTimeMillis()}",
                "capturing",
                JSONObject().put("target", targetPkg).toString()
            )

            isRunning.set(true)

            dbThread = Thread({ runDbFlusher() }, "RP-DbFlusher").apply { start() }
            selectorThread = Thread({ runSelectorLoop() }, "RP-NetSelector").apply { start() }
            tunThread = Thread({ runTunReader(pfd) }, "RP-TunReader").apply { start() }

            // The watcher uses the same gateway/auth/protocol logic as the supplied pass.py.
            // It runs as a separate authenticated UDP/KCP session and joins announced rooms itself.
            embeddedRoomWatcher = EmbeddedRoomWatcher(
                context = applicationContext,
                db = db,
                sessionIdProvider = { sessionId },
                artifactIdProvider = { artifactId },
                packetIndex = { pktIndex.incrementAndGet() },
                status = { note -> lastStatusNote = note }
            ).also { it.start() }
        } catch (e: Exception) {
            lastStatusNote = "Start failed: ${e.message}"
            stopCapture()
        }
    }

    private fun stopCapture() {
        try { embeddedRoomWatcher?.stop() } catch (_: Exception) {}
        embeddedRoomWatcher = null
        isRunning.set(false)
        try { selector?.wakeup() } catch (_: Exception) {}
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
        tunOut = null

        for (u in udpSessions.values) {
            try { u.channel.close() } catch (_: Exception) {}
        }
        udpSessions.clear()
        for (t in tcpSessions.values) {
            try { t.channel.close() } catch (_: Exception) {}
        }
        tcpSessions.clear()
        kcpReassembler.clear()
        activeTcpFlows.set(0)
        activeUdpFlows.set(0)

        try { selector?.close() } catch (_: Exception) {}
        selector = null

        // Wait briefly for DB queue to drain cleanly so zero tail packets are lost
        try { dbThread?.join(2500) } catch (_: Exception) {}

        val writer = pcapWriter
        pcapWriter = null
        writer?.close()
        if (artifactId > 0 && writer != null) {
            val f = writer.file
            val sz = if (f.exists()) f.length() else 0L
            db.updateArtifactSummary(
                artifactId,
                "captured",
                JSONObject()
                    .put("target", currentTargetPkg)
                    .put("packets", livePacketCounter.get())
                    .put("kcp_messages", kcpDecodedCounter.get())
                    .put("dropped", droppedCounter.get())
                    .put("pcap_bytes", sz)
                    .toString(),
                sz
            )
        }
        lastStatusNote = "Stopped (${livePacketCounter.get()} pkts, ${kcpDecodedCounter.get()} decoded KCP msgs, ${droppedCounter.get()} dropped)"
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Exception) {}
        stopSelf()
    }

    override fun onRevoke() {
        stopCapture()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (isRunning.get()) stopCapture()
        super.onDestroy()
    }

    private fun writeToTun(ipPacket: ByteArray) {
        pcapWriter?.writePacket(ipPacket)
        synchronized(tunWriteLock) {
            try {
                tunOut?.write(ipPacket)
            } catch (_: Exception) {}
        }
    }

    private fun enqueueRecord(rec: PacketRecord) {
        if (!dbQueue.offer(rec)) {
            droppedCounter.incrementAndGet()
        }
    }

    private fun enqueueDecoded(
        direction: String,
        transport: String,
        srcIp: String,
        sport: Int,
        dstIp: String,
        dport: Int,
        seq: String,
        payload: ByteArray,
        hostHint: String = ""
    ) {
        val nowMs = System.currentTimeMillis()
        // For UDP KCP traffic: unpack EVERY concatenated KCP segment & reassemble fragmented envelopes!
        if (transport == "UDP" && payload.size >= 24) {
            val segs = KcpReassembler.parseAllKcpSegments(payload)
            if (segs.isNotEmpty()) {
                var emittedMsg = false
                for (seg in segs) {
                    if (seg.cmd == 81 && seg.data.isNotEmpty()) {
                        val remoteEp = if (direction == "outbound") "$dstIp:$dport" else "$srcIp:$sport"
                        val decodedMsgs = kcpReassembler.feedPushSegment(direction, seg, remoteEp)
                        for (dm in decodedMsgs) {
                            emittedMsg = true
                            val idx = pktIndex.incrementAndGet()
                            livePacketCounter.set(idx)
                            kcpDecodedCounter.incrementAndGet()
                            val dStr = dm.decodedJson.toString()
                            val strSearch = dm.extractedStrings.toString()
                            val rec = PacketRecord(
                                artifactId = artifactId,
                                sessionId = sessionId,
                                packetIndex = idx,
                                timestamp = utcNowMs(),
                                timestampEpoch = nowMs / 1000.0,
                                direction = direction,
                                transport = "UDP",
                                appProtocol = "KCP_MSG",
                                src = "$srcIp:$sport",
                                dst = "$dstIp:$dport",
                                serviceId = dm.serviceId,
                                commandId = dm.commandId,
                                eventId = dm.conv,
                                seqNum = dm.seqNum,
                                payloadSize = dm.rawBytes.size,
                                rawHex = Redactor.bytesToHex(dm.rawBytes, 16384),
                                decodedJson = dStr,
                                decoderStatus = "decoded",
                                compression = dm.compression,
                                searchableText = Redactor.redactText("KCP_MSG $direction svc:${dm.serviceId} cmd:${dm.commandId} $strSearch $dStr").take(6000)
                            )
                            enqueueRecord(rec)
                        }
                    }
                }
                // Valid KCP datagram handled by stream reassembler (ACKs, retransmissions, and buffered
                // multi-segment chunks stay in streamBuf and raw packets are preserved in the .pcap).
                return
            }
        }

        val idx = pktIndex.incrementAndGet()
        livePacketCounter.set(idx)
        val remoteIp = if (direction == "outbound") dstIp else srcIp
        val resolvedHost = hostHint.ifEmpty { ipToHostCache[remoteIp] ?: "" }
        val rec = PacketDecoders.decodeLiveTransportPayload(
            artifactId = artifactId,
            sessionId = sessionId,
            packetIndex = idx,
            tsMillis = nowMs,
            direction = direction,
            transport = transport,
            src = "$srcIp:$sport",
            dst = "$dstIp:$dport",
            sport = sport,
            dport = dport,
            seqNumInit = seq,
            payload = payload,
            knownHost = resolvedHost
        )
        if (rec.appProtocol == "TLS_SNI") {
            try {
                val sni = JSONObject(rec.decodedJson).optString("sni", "")
                if (sni.isNotEmpty()) ipToHostCache[remoteIp] = sni
            } catch (_: Exception) {}
        }
        enqueueRecord(rec)
    }

    private fun runDbFlusher() {
        val batch = ArrayList<PacketRecord>(128)
        while (isRunning.get() || dbQueue.isNotEmpty()) {
            try {
                val first = dbQueue.poll(200, TimeUnit.MILLISECONDS)
                if (first != null) {
                    batch.add(first)
                    dbQueue.drainTo(batch, 127)
                    db.insertPackets(batch)
                    batch.clear()
                }
            } catch (_: InterruptedException) {
                break
            } catch (_: Exception) {
                batch.clear()
            }
        }
    }

    private fun runTunReader(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        while (isRunning.get()) {
            val len = try {
                input.read(buf)
            } catch (_: Exception) {
                break
            }
            if (len <= 0) {
                try { Thread.sleep(2) } catch (_: InterruptedException) { break }
                continue
            }
            val packet = buf.copyOfRange(0, len)
            val version = (packet[0].toInt() and 0xFF) ushr 4
            if (version != 4 || len < 20) continue
            pcapWriter?.writePacket(packet)

            val ihl = (packet[0].toInt() and 0x0F) * 4
            if (ihl < 20 || ihl >= len) continue
            val proto = packet[9].toInt() and 0xFF
            val srcIp = packet.copyOfRange(12, 16)
            val dstIp = packet.copyOfRange(16, 20)

            when (proto) {
                17 -> handleOutboundUdp(srcIp, dstIp, packet, ihl, len)
                6 -> handleOutboundTcp(srcIp, dstIp, packet, ihl, len)
            }
        }
    }

    private fun handleOutboundUdp(srcIp: ByteArray, dstIp: ByteArray, pkt: ByteArray, ihl: Int, totalLen: Int) {
        if (ihl + 8 > totalLen) return
        val sport = IpPacketBuilder.u16be(pkt, ihl)
        val dport = IpPacketBuilder.u16be(pkt, ihl + 2)
        val ulen = IpPacketBuilder.u16be(pkt, ihl + 4)
        val payloadEnd = minOf(totalLen, ihl + maxOf(8, ulen))
        val payload = pkt.copyOfRange(ihl + 8, payloadEnd)

        val srcStr = IpPacketBuilder.ipBytesToString(srcIp)
        val dstStr = IpPacketBuilder.ipBytesToString(dstIp)
        val key = "$sport->$dstStr:$dport"

        enqueueDecoded("outbound", "UDP", srcStr, sport, dstStr, dport, "", payload)

        try {
            var sess = udpSessions[key]
            if (sess == null || !sess.channel.isOpen) {
                val ch = DatagramChannel.open()
                ch.configureBlocking(false)
                if (!protect(ch.socket())) {
                    ch.close()
                    return
                }
                ch.connect(InetSocketAddress(InetAddress.getByAddress(dstIp), dport))
                sess = UdpSession(key, srcIp, sport, dstIp, dport, ch)
                udpSessions[key] = sess
                activeUdpFlows.set(udpSessions.size)
                selector?.let { sel ->
                    sel.wakeup()
                    synchronized(sel) {
                        ch.register(sel, SelectionKey.OP_READ, sess)
                    }
                }
            }
            sess.lastActive = System.currentTimeMillis()
            sess.channel.write(ByteBuffer.wrap(payload))
        } catch (_: Exception) {
            udpSessions.remove(key)?.let { try { it.channel.close() } catch (_: Exception) {} }
            activeUdpFlows.set(udpSessions.size)
        }
    }

    private fun handleOutboundTcp(srcIp: ByteArray, dstIp: ByteArray, pkt: ByteArray, ihl: Int, totalLen: Int) {
        if (ihl + 20 > totalLen) return
        val sport = IpPacketBuilder.u16be(pkt, ihl)
        val dport = IpPacketBuilder.u16be(pkt, ihl + 2)
        val seq = IpPacketBuilder.u32be(pkt, ihl + 4)
        val dataOff = ((pkt[ihl + 12].toInt() and 0xFF) ushr 4) * 4
        if (ihl + dataOff > totalLen) return
        val flags = pkt[ihl + 13].toInt() and 0x3F
        val payload = if (ihl + dataOff < totalLen) pkt.copyOfRange(ihl + dataOff, totalLen) else ByteArray(0)

        val srcStr = IpPacketBuilder.ipBytesToString(srcIp)
        val dstStr = IpPacketBuilder.ipBytesToString(dstIp)
        val key = "$sport->$dstStr:$dport"

        val isSyn = (flags and IpPacketBuilder.TCP_SYN) != 0
        val isFin = (flags and IpPacketBuilder.TCP_FIN) != 0
        val isRst = (flags and IpPacketBuilder.TCP_RST) != 0

        if (isRst) {
            closeTcpSession(key, sendRstToClient = false)
            return
        }

        if (isSyn && (flags and IpPacketBuilder.TCP_ACK) == 0) {
            closeTcpSession(key, sendRstToClient = false)
            try {
                val ch = SocketChannel.open()
                ch.configureBlocking(false)
                if (!protect(ch.socket())) {
                    ch.close()
                    return
                }
                val sSeq = initialSeqGen.addAndGet(64000L)
                val sess = TcpSession(
                    key = key,
                    clientIp = srcIp,
                    clientPort = sport,
                    remoteIp = dstIp,
                    remotePort = dport,
                    channel = ch,
                    serverSeq = sSeq,
                    clientNextSeq = (seq + 1L) and 0xFFFFFFFFL,
                    state = "CONNECTING"
                )
                tcpSessions[key] = sess
                activeTcpFlows.set(tcpSessions.size)

                val connected = ch.connect(InetSocketAddress(InetAddress.getByAddress(dstIp), dport))
                if (connected) {
                    onTcpConnected(sess)
                } else {
                    selector?.let { sel ->
                        sel.wakeup()
                        synchronized(sel) {
                            ch.register(sel, SelectionKey.OP_CONNECT, sess)
                        }
                    }
                }
            } catch (_: Exception) {
                val rst = IpPacketBuilder.buildIpv4Tcp(
                    dstIp, dport, srcIp, sport, 0L, (seq + 1L) and 0xFFFFFFFFL,
                    IpPacketBuilder.TCP_RST or IpPacketBuilder.TCP_ACK
                )
                writeToTun(rst)
            }
            return
        }

        val sess = tcpSessions[key] ?: return
        sess.lastActive = System.currentTimeMillis()

        if (payload.isNotEmpty()) {
            val expectedEnd = (seq + payload.size) and 0xFFFFFFFFL
            if (seq == sess.clientNextSeq || sess.state == "ESTABLISHED") {
                sess.clientNextSeq = expectedEnd
                if (sess.sniHost.isEmpty()) {
                    PacketDecoders.parseTlsClientHello(payload)?.optString("sni", "")?.let {
                        if (it.isNotEmpty()) {
                            sess.sniHost = it
                            ipToHostCache[dstStr] = it
                        }
                    }
                }
                enqueueDecoded("outbound", "TCP", srcStr, sport, dstStr, dport, seq.toString(), payload, sess.sniHost)

                val ackPkt = IpPacketBuilder.buildIpv4Tcp(
                    dstIp, dport, srcIp, sport, sess.serverSeq, sess.clientNextSeq,
                    IpPacketBuilder.TCP_ACK
                )
                writeToTun(ackPkt)

                synchronized(sess) {
                    sess.pendingOut.addLast(payload)
                    flushTcpOutbound(sess)
                }
            }
        }

        if (isFin) {
            sess.clientNextSeq = (sess.clientNextSeq + 1L) and 0xFFFFFFFFL
            val finAck = IpPacketBuilder.buildIpv4Tcp(
                dstIp, dport, srcIp, sport, sess.serverSeq, sess.clientNextSeq,
                IpPacketBuilder.TCP_FIN or IpPacketBuilder.TCP_ACK
            )
            sess.serverSeq = (sess.serverSeq + 1L) and 0xFFFFFFFFL
            writeToTun(finAck)
            closeTcpSession(key, sendRstToClient = false)
        }
    }

    private fun onTcpConnected(sess: TcpSession) {
        sess.state = "ESTABLISHED"
        val rIp = IpPacketBuilder.ipBytesToString(sess.remoteIp)
        val cIp = IpPacketBuilder.ipBytesToString(sess.clientIp)
        val host = ipToHostCache[rIp] ?: ""
        val idx = pktIndex.incrementAndGet()
        livePacketCounter.set(idx)
        val nowMs = System.currentTimeMillis()
        val dstLabel = if (host.isNotEmpty()) "$host ($rIp:${sess.remotePort})" else "$rIp:${sess.remotePort}"
        val metaJson = JSONObject()
            .put("event", "TCP_CONNECT")
            .put("remote_ip", rIp)
            .put("remote_port", sess.remotePort)
            .put("resolved_host", host)
        enqueueRecord(
            PacketRecord(
                artifactId = artifactId,
                sessionId = sessionId,
                packetIndex = idx,
                timestamp = utcNowMs(),
                timestampEpoch = nowMs / 1000.0,
                direction = "outbound",
                transport = "TCP",
                appProtocol = "TCP_CONNECT",
                src = "$cIp:${sess.clientPort}",
                dst = dstLabel,
                serviceId = "",
                commandId = "SYN_OK",
                eventId = "PORT_${sess.remotePort}",
                seqNum = sess.clientNextSeq.toString(),
                payloadSize = 0,
                rawHex = "",
                decodedJson = metaJson.toString(),
                decoderStatus = "metadata_only",
                compression = "none",
                searchableText = "TCP_CONNECT $dstLabel port:${sess.remotePort} $host"
            )
        )
        val synAck = IpPacketBuilder.buildIpv4Tcp(
            srcIp = sess.remoteIp,
            srcPort = sess.remotePort,
            dstIp = sess.clientIp,
            dstPort = sess.clientPort,
            seqNum = sess.serverSeq,
            ackNum = sess.clientNextSeq,
            flags = IpPacketBuilder.TCP_SYN or IpPacketBuilder.TCP_ACK,
            mssOption = 1360
        )
        sess.serverSeq = (sess.serverSeq + 1L) and 0xFFFFFFFFL
        writeToTun(synAck)
        selector?.let { sel ->
            sel.wakeup()
            synchronized(sel) {
                if (sess.channel.isOpen) {
                    sess.channel.register(sel, SelectionKey.OP_READ, sess)
                }
            }
        }
    }

    private fun flushTcpOutbound(sess: TcpSession) {
        try {
            while (sess.pendingOut.isNotEmpty() && sess.channel.isConnected) {
                val data = sess.pendingOut.first()
                val bb = ByteBuffer.wrap(data)
                val written = sess.channel.write(bb)
                if (written < data.size) {
                    sess.pendingOut.removeFirst()
                    if (written > 0) {
                        sess.pendingOut.addFirst(data.copyOfRange(written, data.size))
                    } else {
                        sess.pendingOut.addFirst(data)
                    }
                    selector?.let { sel ->
                        sel.wakeup()
                        synchronized(sel) {
                            sess.channel.keyFor(sel)?.interestOps(SelectionKey.OP_READ or SelectionKey.OP_WRITE)
                        }
                    }
                    break
                } else {
                    sess.pendingOut.removeFirst()
                }
            }
        } catch (_: Exception) {
            closeTcpSession(sess.key, sendRstToClient = true)
        }
    }

    private fun closeTcpSession(key: String, sendRstToClient: Boolean) {
        val sess = tcpSessions.remove(key) ?: return
        activeTcpFlows.set(tcpSessions.size)
        if (sendRstToClient) {
            val rst = IpPacketBuilder.buildIpv4Tcp(
                sess.remoteIp, sess.remotePort, sess.clientIp, sess.clientPort,
                sess.serverSeq, sess.clientNextSeq, IpPacketBuilder.TCP_RST or IpPacketBuilder.TCP_ACK
            )
            writeToTun(rst)
        }
        try { sess.channel.close() } catch (_: Exception) {}
    }

    private fun runSelectorLoop() {
        val readBuf = ByteBuffer.allocate(16384)
        var lastCleanup = System.currentTimeMillis()

        while (isRunning.get()) {
            val sel = selector ?: break
            try {
                val ready = sel.select(250)
                if (ready > 0) {
                    val iter = sel.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        iter.remove()
                        if (!key.isValid) continue

                        val att = key.attachment()
                        when (att) {
                            is UdpSession -> handleInboundUdp(att, readBuf)
                            is TcpSession -> {
                                if (key.isConnectable) {
                                    try {
                                        if (att.channel.finishConnect()) onTcpConnected(att)
                                    } catch (_: Exception) {
                                        closeTcpSession(att.key, sendRstToClient = true)
                                    }
                                } else {
                                    if (key.isValid && key.isWritable) {
                                        synchronized(att) {
                                            flushTcpOutbound(att)
                                            if (att.pendingOut.isEmpty() && key.isValid) {
                                                key.interestOps(SelectionKey.OP_READ)
                                            }
                                        }
                                    }
                                    if (key.isValid && key.isReadable) {
                                        handleInboundTcp(att, readBuf)
                                    }
                                }
                            }
                        }
                    }
                }
                synchronized(sel) {}

                val now = System.currentTimeMillis()
                if (now - lastCleanup > 15_000L) {
                    lastCleanup = now
                    cleanupIdleFlows(now)
                }
            } catch (_: Exception) {
                if (!isRunning.get()) break
            }
        }
    }

    private fun handleInboundUdp(sess: UdpSession, readBuf: ByteBuffer) {
        try {
            readBuf.clear()
            val n = sess.channel.read(readBuf)
            if (n <= 0) return
            sess.lastActive = System.currentTimeMillis()
            val payload = ByteArray(n)
            readBuf.flip()
            readBuf.get(payload)

            val srcStr = IpPacketBuilder.ipBytesToString(sess.remoteIp)
            val dstStr = IpPacketBuilder.ipBytesToString(sess.clientIp)
            enqueueDecoded("inbound", "UDP", srcStr, sess.remotePort, dstStr, sess.clientPort, "", payload)

            val ipPkt = IpPacketBuilder.buildIpv4Udp(
                sess.remoteIp, sess.remotePort, sess.clientIp, sess.clientPort, payload
            )
            writeToTun(ipPkt)
        } catch (_: Exception) {
            udpSessions.remove(sess.key)
            activeUdpFlows.set(udpSessions.size)
            try { sess.channel.close() } catch (_: Exception) {}
        }
    }

    private fun handleInboundTcp(sess: TcpSession, readBuf: ByteBuffer) {
        try {
            readBuf.clear()
            val n = sess.channel.read(readBuf)
            if (n < 0) {
                val fin = IpPacketBuilder.buildIpv4Tcp(
                    sess.remoteIp, sess.remotePort, sess.clientIp, sess.clientPort,
                    sess.serverSeq, sess.clientNextSeq, IpPacketBuilder.TCP_FIN or IpPacketBuilder.TCP_ACK
                )
                sess.serverSeq = (sess.serverSeq + 1L) and 0xFFFFFFFFL
                writeToTun(fin)
                closeTcpSession(sess.key, sendRstToClient = false)
                return
            }
            if (n == 0) return
            sess.lastActive = System.currentTimeMillis()
            val allData = ByteArray(n)
            readBuf.flip()
            readBuf.get(allData)

            val srcStr = IpPacketBuilder.ipBytesToString(sess.remoteIp)
            val dstStr = IpPacketBuilder.ipBytesToString(sess.clientIp)
            enqueueDecoded("inbound", "TCP", srcStr, sess.remotePort, dstStr, sess.clientPort, sess.serverSeq.toString(), allData, sess.sniHost)

            var offset = 0
            val mss = 1360
            while (offset < allData.size) {
                val end = minOf(allData.size, offset + mss)
                val chunk = allData.copyOfRange(offset, end)
                val seg = IpPacketBuilder.buildIpv4Tcp(
                    sess.remoteIp, sess.remotePort, sess.clientIp, sess.clientPort,
                    sess.serverSeq, sess.clientNextSeq,
                    IpPacketBuilder.TCP_PSH or IpPacketBuilder.TCP_ACK,
                    payload = chunk
                )
                sess.serverSeq = (sess.serverSeq + chunk.size) and 0xFFFFFFFFL
                writeToTun(seg)
                offset = end
            }
        } catch (_: Exception) {
            closeTcpSession(sess.key, sendRstToClient = true)
        }
    }

    private fun cleanupIdleFlows(now: Long) {
        for ((k, u) in udpSessions.entries.toList()) {
            if (now - u.lastActive > 60_000L) {
                udpSessions.remove(k)
                try { u.channel.close() } catch (_: Exception) {}
            }
        }
        activeUdpFlows.set(udpSessions.size)
        for ((k, t) in tcpSessions.entries.toList()) {
            if (now - t.lastActive > 180_000L) {
                closeTcpSession(k, sendRstToClient = false)
            }
        }
        activeTcpFlows.set(tcpSessions.size)
    }
}
