package com.research.redpacketstudio

import android.content.Context
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean

/** Starts the existing pass.py auto-room protocol inside the app and imports its live events. */
class EmbeddedRoomWatcher(
    private val context: Context,
    private val db: ResearchDb,
    private val sessionIdProvider: () -> Long,
    private val artifactIdProvider: () -> Long,
    private val packetIndex: () -> Int,
    private val status: (String) -> Unit
) {
    private val running = AtomicBoolean(false)
    private val directory = File(context.filesDir, "room_watcher")
    private val eventsFile = File(directory, "auto_red_packet_rooms_events.jsonl")
    private var pythonThread: Thread? = null
    private var readerThread: Thread? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        directory.mkdirs()
        eventsFile.delete()
        readerThread = Thread({ readEventsLoop() }, "RP-RoomEventReader").apply { start() }
        pythonThread = Thread({
            try {
                if (!running.get()) return@Thread
                if (!Python.isStarted()) Python.start(AndroidPlatform(context.applicationContext))
                if (!running.get()) return@Thread
                status("Auto room watcher connected to UDP gateway; waiting for red-packet notifications")
                Python.getInstance().getModule("room_client").callAttr("run_auto", directory.absolutePath)
            } catch (t: Throwable) {
                status("Auto room watcher error: ${t.message ?: t.javaClass.simpleName}")
            } finally {
                running.set(false)
            }
        }, "RP-AutoRoomClient").apply { isDaemon = true; start() }
    }

    fun stop() {
        if (!running.getAndSet(false)) return
        try {
            if (Python.isStarted()) Python.getInstance().getModule("room_client").callAttr("stop_auto")
        } catch (_: Throwable) {}
        readerThread?.interrupt()
        try { pythonThread?.join(1500) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        status("Auto room watcher stopped")
    }

    private fun readEventsLoop() {
        var offset = 0L
        while (running.get() && !Thread.currentThread().isInterrupted) {
            try {
                if (eventsFile.exists() && eventsFile.length() > offset) {
                    RandomAccessFile(eventsFile, "r").use { raf ->
                        raf.seek(offset)
                        while (true) {
                            val bytes = readUtf8Line(raf) ?: break
                            offset = raf.filePointer
                            if (bytes.isNotBlank()) importEvent(bytes)
                        }
                        offset = raf.filePointer
                    }
                }
                Thread.sleep(350)
            } catch (_: InterruptedException) {
                break
            } catch (t: Throwable) {
                status("Room event reader: ${t.message ?: "error"}")
                try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
            }
        }
    }

    private fun readUtf8Line(raf: RandomAccessFile): String? {
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val b = raf.read()
            if (b == -1) return null // Keep the offset unchanged until the writer finishes the JSONL line.
            if (b == 10) return String(out.toByteArray(), StandardCharsets.UTF_8).trimEnd('\r')
            out.write(b)
        }
    }

    private fun importEvent(line: String) {
        val event = try { JSONObject(line) } catch (_: Exception) { return }
        val svc = event.optInt("svc", -1)
        val cmd = event.optInt("cmd", -1)
        val kind = event.optString("kind", "pass_py_event")
        val roomId = event.optLong("room_id", event.optLong("room", 0L))
        val phase = event.optString("phase", kind)
        val decoded = JSONObject().put("source", "embedded_pass.py").put("event", event)
        val search = "AUTO_ROOM $kind svc=$svc cmd=$cmd room_id=$roomId phase=$phase ${event.optString("label", "")} ${event.optJSONArray("semantic")?.toString().orEmpty()}"
        val now = System.currentTimeMillis()
        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(now))
        val record = PacketRecord(
            artifactId = artifactIdProvider(),
            sessionId = sessionIdProvider(),
            packetIndex = packetIndex(),
            timestamp = iso,
            timestampEpoch = now / 1000.0,
            direction = if (kind.startsWith("app_") || kind.startsWith("global_red_packet")) "inbound" else "watcher",
            transport = "UDP/KCP",
            appProtocol = "AUTO_ROOM_WATCHER",
            src = "172.65.178.124:11000",
            dst = "local",
            serviceId = if (svc >= 0) svc.toString() else "",
            commandId = if (cmd >= 0) cmd.toString() else kind,
            eventId = if (roomId > 0) roomId.toString() else phase,
            seqNum = event.opt("seq")?.toString() ?: "",
            payloadSize = event.optString("raw_body_hex", "").length / 2,
            rawHex = event.optString("raw_body_hex", ""),
            decodedJson = decoded.toString(),
            decoderStatus = "decoded",
            compression = event.optString("compression", ""),
            searchableText = search.take(6000)
        )
        try { db.insertPackets(listOf(record)) } catch (_: Exception) {}
        if (kind == "global_red_packet_room") status("Red-packet room detected: $roomId — looking up and joining")
        if (svc == 2 && cmd == 4 && event.optInt("code", 0) == 200) status("Joined red-packet room ${event.optLong("room", roomId)} — monitoring rain events")
        if (svc == 1001 && cmd == 2) status("Live rain event received for room ${event.optLong("room", roomId)}")
    }
}
