package org.openawdl.app

/**
 * The app's UI state machine, free of Android types so it runs in JVM tests.
 *
 * The Activity owns navigation and the backend process; this class only
 * folds backend events into what the six screens display. It never decides
 * a protocol message by itself: explicit Accept/Decline still needs a user
 * tap.
 */
enum class SessionPhase { STOPPED, STARTING, SHARING, STOPPING }

enum class TransferPhase { RUNNING, DONE, FAILED, CANCELLED }

data class Transfer(
    val id: Long,
    val direction: String,
    val received: Long = 0,
    val total: Long? = null,
    val phase: TransferPhase = TransferPhase.RUNNING,
    val files: List<ReceivedFile> = emptyList(),
    val error: String? = null,
) {
    /** 0..1, or `null` when the sender announced no size. */
    val fraction: Double?
        get() = total?.takeIf { it > 0 }?.let { (received.toDouble() / it).coerceIn(0.0, 1.0) }
}

data class PendingRequestUi(
    val id: Long,
    val sender: String,
    val model: String,
    val peer: String,
    val files: List<RequestFile>,
    val offered: Long?,
    val sha256: String,
    val unverified: Boolean,
)

data class UiState(
    val phase: SessionPhase = SessionPhase.STOPPED,
    val freq: Int? = null,
    val ifname: String? = null,
    val receiveAddr: String? = null,
    val peers: List<Peer> = emptyList(),
    val pending: PendingRequestUi? = null,
    val transfers: List<Transfer> = emptyList(),
    val compat: CompatReport = CompatReport.empty,
    val diagnostics: Diagnostics = Diagnostics.empty,
    val sendFileId: String? = null,
    val sendFileName: String? = null,
    val selectedPeer: Peer? = null,
    val errors: List<String> = emptyList(),
    val status: String = "backend connecting",
    val backendConnected: Boolean = false,
) {
    val sharing: Boolean
        get() = phase == SessionPhase.SHARING
}

class AppStateMachine {
    var state: UiState = UiState()
        private set

    fun onBackendConnected(connected: Boolean) {
        state = state.copy(
            backendConnected = connected,
            status = if (connected) "backend ready" else "backend not running",
            phase = if (!connected) SessionPhase.STOPPED else state.phase,
        )
        if (!connected) {
            state = state.copy(receiveAddr = null, pending = null)
        }
    }

    fun onRequestStart(freq: Int?) {
        state = state.copy(
            phase = SessionPhase.STARTING,
            status = "starting AWDL session",
            freq = freq ?: state.freq,
        )
    }

    fun onRequestStop() {
        state = state.copy(
            phase = SessionPhase.STOPPING,
            status = "stopping sharing",
        )
    }

    fun onSession(event: BackendEvent.State) {
        state = when (event.state) {
            "starting" -> state.copy(phase = SessionPhase.STARTING, status = "starting AWDL session")
            "sharing" -> state.copy(
                phase = SessionPhase.SHARING,
                freq = event.freq ?: state.freq,
                ifname = event.ifname,
                status = "sharing",
            )
            "receiving" -> state.copy(
                receiveAddr = event.addr ?: state.receiveAddr,
                status = "accepting AirDrop requests",
            )
            "stopped_receiving" -> state.copy(
                receiveAddr = null,
                pending = null,
                status = "receiving stopped",
            )
            "stopped" -> state.copy(
                phase = SessionPhase.STOPPED,
                receiveAddr = null,
                pending = null,
                peers = emptyList(),
                status = event.reason?.let { "stopped: $it" } ?: "stopped",
            )
            else -> state
        }
    }

    fun onPeers(peers: List<Peer>) {
        state = state.copy(peers = peers, status = "${peers.size} AirDrop receiver(s)")
    }

    fun onCompat(report: CompatReport) {
        state = state.copy(compat = report, status = "compatibility checked")
    }

    fun onDiagnostics(diagnostics: Diagnostics) {
        state = state.copy(diagnostics = diagnostics, status = "diagnostics refreshed")
    }

    fun onRequest(event: BackendEvent.Request) {
        state = state.copy(
            pending = PendingRequestUi(
                id = event.requestId,
                sender = event.sender,
                model = event.model,
                peer = event.peer,
                files = event.files,
                offered = event.offered,
                sha256 = event.sha256,
                unverified = event.unverified,
            ),
            status = "request from ${event.sender.ifEmpty { "unknown sender" }}",
        )
    }

    fun onAnswered(requestId: Long, accepted: Boolean) {
        if (state.pending?.id != requestId) return
        state = state.copy(
            pending = null,
            status = if (accepted) "accepted request $requestId" else "declined request $requestId",
        )
    }

    fun onProgress(transferId: Long, received: Long, total: Long?, direction: String = "receive") {
        val existing = state.transfers.find { it.id == transferId }
        val transfer = (existing ?: Transfer(transferId, direction)).copy(
            received = received,
            total = total ?: existing?.total,
            phase = TransferPhase.RUNNING,
        )
        replace(transfer)
    }

    fun onDone(
        transferId: Long,
        files: List<ReceivedFile>,
        direction: String = "receive",
    ) {
        val existing = state.transfers.find { it.id == transferId }
            ?: Transfer(transferId, direction)
        replace(
            existing.copy(
                phase = TransferPhase.DONE,
                received = existing.total ?: existing.received,
                files = files,
                error = null,
            ),
        )
        if (state.pending?.id == transferId) {
            state = state.copy(pending = null)
        }
        state = state.copy(status = "transfer $transferId received")
    }

    fun onFailed(transferId: Long, message: String, direction: String = "receive") {
        val existing = state.transfers.find { it.id == transferId }
            ?: Transfer(transferId, direction)
        replace(existing.copy(phase = TransferPhase.FAILED, error = message))
        state = state.copy(status = "transfer $transferId failed")
    }

    fun onCancelled(transferId: Long) {
        val existing = state.transfers.find { it.id == transferId } ?: return
        replace(existing.copy(phase = TransferPhase.CANCELLED))
        state = state.copy(status = "transfer $transferId cancelled")
    }

    fun onSendFile(fileId: String, name: String) {
        state = state.copy(sendFileId = fileId, sendFileName = name, status = "file selected: $name")
    }

    fun onPeerSelected(peer: Peer) {
        state = state.copy(selectedPeer = peer, status = "receiver selected")
    }

    /** A command failed; the code is stable, the detail is for the user. */
    fun onCommandError(code: String?, detail: String?) {
        val text = listOfNotNull(code, detail).joinToString(": ")
        state = state.copy(
            errors = (state.errors + text).takeLast(20),
            status = text,
            phase = if (state.phase == SessionPhase.STARTING) {
                SessionPhase.STOPPED
            } else {
                state.phase
            },
        )
    }

    fun onUnsolicitedError(message: String) {
        state = state.copy(
            errors = (state.errors + message).takeLast(20),
            status = message,
        )
    }

    fun onStderr(line: String) {
        state = state.copy(errors = (state.errors + line).takeLast(20))
    }

    private fun replace(transfer: Transfer) {
        state = state.copy(
            transfers = state.transfers.filterNot { it.id == transfer.id } + transfer,
        )
    }
}
