package org.openawdl.app

import com.google.gson.Gson
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * The backend's line-delimited JSON protocol, app side.
 *
 * Every request is one JSON object with a numeric `id` and a fixed `cmd`;
 * the backend answers every request with `{"event":"reply","id":...}` and
 * pushes `state`, `request`, `progress`, `file`, `done` and `error` events.
 * Nothing here knows a path or a shell string: file ids name one component
 * under the app's own send directory, and the backend confines them.
 */
object Protocol {
    const val MAX_LINE = 64 * 1024
    const val AIRDROP_SERVICE = "_airdrop._tcp"

    private val gson = Gson()

    fun command(id: Long, cmd: String, body: JsonObject = JsonObject()): String {
        val objectValue = JsonObject()
        objectValue.addProperty("id", id)
        objectValue.addProperty("cmd", cmd)
        body.entrySet().forEach { (key, value) -> objectValue.add(key, value) }
        return gson.toJson(objectValue)
    }

    fun compatCheck(id: Long): String = command(id, "compat_check")

    fun sessionStart(id: Long, freq: Int): String {
        val body = JsonObject()
        body.addProperty("freq", freq)
        return command(id, "session_start", body)
    }

    fun sessionStop(id: Long): String = command(id, "session_stop")

    fun browse(id: Long, seconds: Int = 8): String {
        val body = JsonObject()
        body.addProperty("seconds", seconds)
        return command(id, "browse", body)
    }

    fun send(id: Long, peer: String, fileIds: List<String>): String {
        val body = JsonObject()
        body.addProperty("peer", peer)
        val ids = JsonArray()
        fileIds.forEach { ids.add(it) }
        body.add("file_ids", ids)
        return command(id, "send", body)
    }

    fun receiveStart(id: Long): String = command(id, "receive_start")

    fun answer(id: Long, requestId: Long, accept: Boolean): String {
        val body = JsonObject()
        body.addProperty("request_id", requestId)
        body.addProperty("accept", accept)
        return command(id, "answer", body)
    }

    fun cancel(id: Long, transferId: Long): String {
        val body = JsonObject()
        body.addProperty("transfer_id", transferId)
        return command(id, "cancel", body)
    }

    fun diagnostics(id: Long): String = command(id, "diagnostics")

    /** Parses one backend line; `null` for anything that is not an event. */
    fun parseEvent(line: String): BackendEvent? {
        if (line.length > MAX_LINE) return BackendEvent.Unknown("oversized")
        return runCatching {
            val element = JsonParser.parseString(line)
            if (!element.isJsonObject) return null
            val obj = element.asJsonObject
            when (obj.string("event")) {
                "reply" -> BackendEvent.Reply(
                    id = obj.long("id") ?: return null,
                    ok = obj.bool("ok") ?: return null,
                    result = obj.objectOrNull("result"),
                    error = obj.string("error"),
                    detail = obj.string("detail"),
                )
                "state" -> BackendEvent.State(
                    state = obj.string("state") ?: return null,
                    freq = obj.int("freq"),
                    ifname = obj.string("ifname"),
                    reason = obj.string("reason"),
                    addr = obj.string("addr"),
                )
                "discovered" -> BackendEvent.Discovered(
                    peer = obj.string("peer") ?: return null,
                    sender = obj.string("sender").orEmpty(),
                )
                "request" -> parseRequest(obj) ?: return null
                "progress" -> BackendEvent.Progress(
                    transferId = obj.long("transfer_id") ?: return null,
                    received = obj.long("received") ?: 0,
                    total = obj.long("total"),
                )
                "file" -> BackendEvent.File(
                    transferId = obj.long("transfer_id") ?: return null,
                    path = obj.string("path").orEmpty(),
                    bytes = obj.long("bytes") ?: 0,
                    sha256 = obj.string("sha256").orEmpty(),
                )
                "done" -> parseDone(obj) ?: return null
                "error" -> BackendEvent.Error(
                    transferId = obj.long("transfer_id"),
                    message = obj.string("message") ?: obj.string("detail").orEmpty(),
                    code = obj.string("error"),
                )
                "urls" -> BackendEvent.Urls(
                    transferId = obj.long("transfer_id") ?: return null,
                    urls = obj.strings("urls"),
                )
                else -> BackendEvent.Unknown(obj.string("event").orEmpty())
            }
        }.getOrNull()
    }

    private fun parseRequest(obj: JsonObject): BackendEvent.Request? {
        val id = obj.long("request_id") ?: return null
        val files = mutableListOf<RequestFile>()
        obj.get("files")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { item ->
            if (item.isJsonObject) {
                val file = item.asJsonObject
                files.add(
                    RequestFile(
                        name = file.string("name").orEmpty(),
                        bytes = file.long("bytes"),
                        directory = file.bool("directory") ?: false,
                    ),
                )
            }
        }
        val urls = obj.strings("urls")
        return BackendEvent.Request(
            requestId = id,
            peer = obj.string("peer").orEmpty(),
            sender = obj.string("sender").orEmpty(),
            model = obj.string("model").orEmpty(),
            files = files,
            urls = urls,
            offered = obj.long("offered"),
            sha256 = obj.string("sha256").orEmpty(),
            unverified = obj.bool("unverified") ?: true,
        )
    }

    private fun parseDone(obj: JsonObject): BackendEvent.Done? {
        val id = obj.long("transfer_id") ?: return null
        val files = mutableListOf<ReceivedFile>()
        obj.get("files")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { item ->
            if (item.isJsonObject) {
                val file = item.asJsonObject
                files.add(
                    ReceivedFile(
                        name = file.string("name").orEmpty(),
                        bytes = file.long("bytes") ?: 0,
                        sha256 = file.string("sha256").orEmpty(),
                    ),
                )
            }
        }
        return BackendEvent.Done(
            transferId = id,
            ok = obj.bool("ok") ?: true,
            paths = obj.strings("paths"),
            files = files,
        )
    }

    /** A compatibility reply, decoded for the screen. */
    fun compatReport(result: JsonObject?): CompatReport {
        if (result == null) return CompatReport.empty
        val params = linkedMapOf<String, String?>()
        result.get("awdl_params")?.takeIf { it.isJsonObject }?.asJsonObject?.entrySet()
            ?.forEach { (key, value) ->
                params[key] = if (value.isJsonNull) null else value.asString
            }
        return CompatReport(
            root = result.bool("root") ?: false,
            kernelPatch = result.bool("kernel_patch") ?: false,
            model = result.string("model").orEmpty(),
            bluetooth = result.bool("bluetooth_adapter") ?: false,
            kernelVersion = result.string("kernel_version").orEmpty(),
            params = params,
            warnings = result.strings("warnings"),
        )
    }

    /** Receiver entries from a `browse` reply. */
    fun peers(result: JsonObject?): List<Peer> {
        if (result == null) return emptyList()
        val array = result.get("peers")?.takeIf { it.isJsonArray }?.asJsonArray ?: return emptyList()
        return array.mapNotNull { item ->
            if (!item.isJsonObject) return@mapNotNull null
            val peer = item.asJsonObject
            Peer(
                instance = peer.string("instance").orEmpty(),
                addr = peer.string("addr"),
                host = peer.string("host"),
                port = peer.int("port"),
                flags = peer.long("flags"),
            )
        }
    }

    fun diagnostics(result: JsonObject?): Diagnostics {
        if (result == null) return Diagnostics.empty
        val counters = linkedMapOf<String, Long>()
        result.get("counters")?.takeIf { it.isJsonObject }?.asJsonObject?.entrySet()
            ?.forEach { (key, value) ->
                runCatching { counters[key] = value.asLong }.getOrNull()
            }
        val state = result.objectOrNull("state")?.string("state")
        return Diagnostics(
            state = state,
            uptimeSecs = result.long("uptime_secs") ?: 0,
            receiving = result.string("receiving"),
            pendingRequests = result.int("pending_requests") ?: 0,
            counters = counters,
            lastErrors = result.strings("last_errors"),
        )
    }
}

sealed interface BackendEvent {
    data class Reply(
        val id: Long,
        val ok: Boolean,
        val result: JsonObject?,
        val error: String?,
        val detail: String?,
    ) : BackendEvent

    data class State(
        val state: String,
        val freq: Int?,
        val ifname: String?,
        val reason: String?,
        val addr: String?,
    ) : BackendEvent

    data class Discovered(val peer: String, val sender: String) : BackendEvent

    data class Request(
        val requestId: Long,
        val peer: String,
        val sender: String,
        val model: String,
        val files: List<RequestFile>,
        val urls: List<String>,
        val offered: Long?,
        val sha256: String,
        val unverified: Boolean,
    ) : BackendEvent

    data class Progress(
        val transferId: Long,
        val received: Long,
        val total: Long?,
    ) : BackendEvent

    data class File(
        val transferId: Long,
        val path: String,
        val bytes: Long,
        val sha256: String,
    ) : BackendEvent

    data class Done(
        val transferId: Long,
        val ok: Boolean,
        val paths: List<String>,
        val files: List<ReceivedFile>,
    ) : BackendEvent

    data class Error(
        val transferId: Long?,
        val message: String,
        val code: String?,
    ) : BackendEvent

    data class Urls(val transferId: Long, val urls: List<String>) : BackendEvent

    data class Unknown(val name: String) : BackendEvent
}

data class RequestFile(val name: String, val bytes: Long?, val directory: Boolean)

data class ReceivedFile(val name: String, val bytes: Long, val sha256: String)

data class Peer(
    val instance: String,
    val addr: String?,
    val host: String?,
    val port: Int?,
    val flags: Long?,
)

data class CompatReport(
    val root: Boolean,
    val kernelPatch: Boolean,
    val model: String,
    val bluetooth: Boolean,
    val kernelVersion: String,
    val params: Map<String, String?>,
    val warnings: List<String>,
) {
    companion object {
        val empty = CompatReport(
            root = false,
            kernelPatch = false,
            model = "",
            bluetooth = false,
            kernelVersion = "",
            params = emptyMap(),
            warnings = emptyList(),
        )
    }
}

data class Diagnostics(
    val state: String?,
    val uptimeSecs: Long,
    val receiving: String?,
    val pendingRequests: Int,
    val counters: Map<String, Long>,
    val lastErrors: List<String>,
) {
    companion object {
        val empty = Diagnostics(null, 0, null, 0, emptyMap(), emptyList())
    }
}

private fun JsonObject.string(key: String): String? =
    runCatching { get(key)?.takeIf { !it.isJsonNull }?.asString }.getOrNull()

private fun JsonObject.long(key: String): Long? =
    runCatching { get(key)?.takeIf { !it.isJsonNull }?.asLong }.getOrNull()

private fun JsonObject.int(key: String): Int? =
    runCatching { get(key)?.takeIf { !it.isJsonNull }?.asInt }.getOrNull()

private fun JsonObject.bool(key: String): Boolean? =
    runCatching { get(key)?.takeIf { !it.isJsonNull }?.asBoolean }.getOrNull()

private fun JsonObject.objectOrNull(key: String): JsonObject? =
    get(key)?.takeIf { it.isJsonObject }?.asJsonObject

private fun JsonObject.strings(key: String): List<String> {
    val array = get(key)?.takeIf { it.isJsonArray }?.asJsonArray ?: return emptyList()
    return array.mapNotNull { runCatching { it.asString }.getOrNull() }
}
