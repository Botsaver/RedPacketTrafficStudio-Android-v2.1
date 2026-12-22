package com.research.redpacketstudio

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

class ResearchDb(context: Context) : SQLiteOpenHelper(context, "red_packet_studio.db", null, 1) {

    private fun utcNow(): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                notes TEXT DEFAULT ''
            )
        """)
        db.execSQL("""
            CREATE TABLE artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                original_uri TEXT NOT NULL,
                file_name TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                status TEXT NOT NULL,
                summary_json TEXT DEFAULT '{}'
            )
        """)
        db.execSQL("""
            CREATE TABLE packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL,
                session_id INTEGER NOT NULL,
                packet_index INTEGER NOT NULL,
                timestamp TEXT,
                timestamp_epoch REAL,
                direction TEXT,
                transport TEXT,
                app_protocol TEXT,
                src TEXT,
                dst TEXT,
                service_id TEXT,
                command_id TEXT,
                event_id TEXT,
                seq_num TEXT,
                payload_size INTEGER,
                raw_hex TEXT,
                decoded_json TEXT,
                decoder_status TEXT,
                compression TEXT,
                searchable_text TEXT
            )
        """)
        db.execSQL("""
            CREATE TABLE apk_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL,
                internal_path TEXT NOT NULL,
                category TEXT NOT NULL,
                line_num INTEGER DEFAULT 0,
                symbol TEXT DEFAULT '',
                snippet TEXT DEFAULT ''
            )
        """)
        db.execSQL("""
            CREATE TABLE protocol_catalogue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_artifact_id INTEGER,
                source_ref TEXT NOT NULL,
                protocol TEXT DEFAULT '',
                service_id TEXT DEFAULT '',
                command_id TEXT DEFAULT '',
                event_id TEXT DEFAULT '',
                endpoint TEXT DEFAULT '',
                label TEXT DEFAULT '',
                confidence TEXT NOT NULL DEFAULT 'inferred',
                notes TEXT DEFAULT ''
            )
        """)
        db.execSQL("""
            CREATE TABLE evidence_mappings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                mapping_type TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                source_id TEXT NOT NULL,
                target_kind TEXT NOT NULL,
                target_id TEXT NOT NULL,
                lifecycle_stage TEXT DEFAULT '',
                confidence TEXT NOT NULL DEFAULT 'inferred',
                provenance TEXT NOT NULL,
                notes TEXT DEFAULT ''
            )
        """)
        db.execSQL("CREATE INDEX idx_packets_session ON packets(session_id)")
        db.execSQL("CREATE INDEX idx_packets_proto ON packets(transport, app_protocol)")
        db.execSQL("CREATE INDEX idx_apk_cat ON apk_entries(category)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {}

    @Synchronized
    fun getOrCreateSession(name: String, notes: String = ""): Long {
        val db = writableDatabase
        db.rawQuery("SELECT id FROM sessions WHERE name = ?", arrayOf(name)).use { c ->
            if (c.moveToFirst()) return c.getLong(0)
        }
        val cv = ContentValues().apply {
            put("name", name)
            put("created_at", utcNow())
            put("notes", notes)
        }
        return db.insert("sessions", null, cv)
    }

    @Synchronized
    fun registerArtifact(
        sessionId: Long, originalUri: String, fileName: String,
        artifactType: String, sizeBytes: Long, sha256: String,
        status: String = "imported", summaryJson: String = "{}"
    ): Long {
        val cv = ContentValues().apply {
            put("session_id", sessionId)
            put("original_uri", originalUri)
            put("file_name", fileName)
            put("artifact_type", artifactType)
            put("size_bytes", sizeBytes)
            put("sha256", sha256)
            put("imported_at", utcNow())
            put("status", status)
            put("summary_json", summaryJson)
        }
        return writableDatabase.insert("artifacts", null, cv)
    }

    @Synchronized
    fun updateArtifactSummary(artifactId: Long, status: String, summaryJson: String, sizeBytes: Long = -1L) {
        val cv = ContentValues().apply {
            put("status", status)
            put("summary_json", summaryJson)
            if (sizeBytes >= 0L) put("size_bytes", sizeBytes)
        }
        writableDatabase.update("artifacts", cv, "id = ?", arrayOf(artifactId.toString()))
    }

    @Synchronized
    fun insertPackets(rows: List<PacketRecord>): Int {
        if (rows.isEmpty()) return 0
        val db = writableDatabase
        db.beginTransaction()
        try {
            val stmt = db.compileStatement("""
                INSERT INTO packets (
                    artifact_id, session_id, packet_index, timestamp, timestamp_epoch,
                    direction, transport, app_protocol, src, dst,
                    service_id, command_id, event_id, seq_num,
                    payload_size, raw_hex, decoded_json, decoder_status,
                    compression, searchable_text
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """)
            for (r in rows) {
                stmt.clearBindings()
                stmt.bindLong(1, r.artifactId)
                stmt.bindLong(2, r.sessionId)
                stmt.bindLong(3, r.packetIndex.toLong())
                stmt.bindString(4, r.timestamp)
                stmt.bindDouble(5, r.timestampEpoch)
                stmt.bindString(6, r.direction)
                stmt.bindString(7, r.transport)
                stmt.bindString(8, r.appProtocol)
                stmt.bindString(9, r.src)
                stmt.bindString(10, r.dst)
                stmt.bindString(11, r.serviceId)
                stmt.bindString(12, r.commandId)
                stmt.bindString(13, r.eventId)
                stmt.bindString(14, r.seqNum)
                stmt.bindLong(15, r.payloadSize.toLong())
                stmt.bindString(16, r.rawHex)
                stmt.bindString(17, r.decodedJson)
                stmt.bindString(18, r.decoderStatus)
                stmt.bindString(19, r.compression)
                stmt.bindString(20, r.searchableText)
                stmt.executeInsert()
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return rows.size
    }

    @Synchronized
    fun insertApkEntries(rows: List<ApkEntryRecord>): Int {
        if (rows.isEmpty()) return 0
        val db = writableDatabase
        db.beginTransaction()
        try {
            val stmt = db.compileStatement(
                "INSERT INTO apk_entries (artifact_id, internal_path, category, line_num, symbol, snippet) VALUES (?,?,?,?,?,?)"
            )
            for (r in rows) {
                stmt.clearBindings()
                stmt.bindLong(1, r.artifactId)
                stmt.bindString(2, r.internalPath)
                stmt.bindString(3, r.category)
                stmt.bindLong(4, r.lineNum.toLong())
                stmt.bindString(5, r.symbol)
                stmt.bindString(6, r.snippet)
                stmt.executeInsert()
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return rows.size
    }

    @Synchronized
    fun addCatalogueEntry(artifactId: Long?, hit: CatalogueHit): Long {
        val validConf = if (hit.confidence in setOf("observed", "correlated", "inferred", "unknown", "not_present")) hit.confidence else "unknown"
        val cv = ContentValues().apply {
            if (artifactId != null) put("source_artifact_id", artifactId)
            put("source_ref", hit.sourceRef)
            put("protocol", hit.protocol)
            put("service_id", hit.serviceId)
            put("command_id", hit.commandId)
            put("event_id", hit.eventId)
            put("endpoint", hit.endpoint)
            put("label", hit.label)
            put("confidence", validConf)
            put("notes", hit.notes)
        }
        return writableDatabase.insert("protocol_catalogue", null, cv)
    }

    @Synchronized
    fun addEvidenceMapping(obj: JSONObject): Long {
        val conf = obj.optString("confidence", "inferred")
        val validConf = if (conf in setOf("observed", "correlated", "inferred", "unknown", "not_present")) conf else "unknown"
        val cv = ContentValues().apply {
            put("created_at", utcNow())
            put("mapping_type", obj.optString("mapping_type", "packet_to_stage"))
            put("source_kind", obj.optString("source_kind", "packet"))
            put("source_id", obj.optString("source_id", ""))
            put("target_kind", obj.optString("target_kind", "stage"))
            put("target_id", obj.optString("target_id", ""))
            put("lifecycle_stage", obj.optString("lifecycle_stage", ""))
            put("confidence", validConf)
            put("provenance", obj.optString("provenance", "researcher_manual"))
            put("notes", obj.optString("notes", ""))
        }
        return writableDatabase.insert("evidence_mappings", null, cv)
    }

    fun queryToJsonArray(sql: String, args: Array<String> = emptyArray()): JSONArray {
        val arr = JSONArray()
        readableDatabase.rawQuery(sql, args).use { c ->
            val cols = c.columnNames
            while (c.moveToNext()) {
                val o = JSONObject()
                for (i in cols.indices) {
                    when (c.getType(i)) {
                        android.database.Cursor.FIELD_TYPE_INTEGER -> o.put(cols[i], c.getLong(i))
                        android.database.Cursor.FIELD_TYPE_FLOAT -> o.put(cols[i], c.getDouble(i))
                        android.database.Cursor.FIELD_TYPE_STRING -> o.put(cols[i], c.getString(i))
                        android.database.Cursor.FIELD_TYPE_NULL -> o.put(cols[i], JSONObject.NULL)
                    }
                }
                arr.put(o)
            }
        }
        return arr
    }

    @Synchronized
    fun clearAll() {
        val db = writableDatabase
        for (t in listOf("packets", "apk_entries", "protocol_catalogue", "evidence_mappings", "artifacts", "sessions")) {
            db.delete(t, null, null)
        }
    }
}
