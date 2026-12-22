package org.openawdl.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.openawdl.bleadvertiser.AirDropAdvertiser
import java.io.File

/**
 * The whole UI: one launcher activity and plain programmatic Views (no
 * AndroidX, no services, no receivers). Every screen is functional; the
 * backend owns privilege and the only IPC is the child's pipes.
 */
class MainActivity : Activity() {
    private enum class Screen { COMPAT, DISCOVERY, SEND, RECEIVE, PROGRESS, DIAGNOSTICS }

    private lateinit var client: BackendClient
    private val model = AppStateMachine()
    private val main = Handler(Looper.getMainLooper())

    private lateinit var statusView: TextView
    private lateinit var content: LinearLayout
    private lateinit var nav: LinearLayout
    private var screen = Screen.COMPAT
    private var chosenFreq = BackendConfig.CHANNELS.first()
    private var advertiser: AirDropAdvertiser? = null
    private var shareAfterPermission = false
    private var receiveTree: Uri? = null

    private val prefs by lazy { getSharedPreferences("openawdl", MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        receiveTree = prefs.getString(PREF_RECEIVE_TREE, null)?.let(Uri::parse)
        buildChrome()

        // Create the app-visible directories before the root backend does,
        // so they carry the app's SELinux label as well as its UID.
        File(filesDir, "send").mkdirs()
        File(filesDir, "receive").mkdirs()
        client = BackendClient(root = filesDir, listener = backendListener)
        if (!client.start()) {
            model.onBackendConnected(false)
            model.onCommandError("backend", "cannot start su -c ${BackendConfig.DEFAULT_BINARY}")
        } else {
            model.onBackendConnected(true)
        }
        render()
    }

    override fun onStop() {
        super.onStop()
        // No background work: leaving the UI ends sharing (BLE and AWDL).
        if (model.state.sharing || model.state.phase == SessionPhase.STARTING) {
            stopSharing()
        }
    }

    override fun onDestroy() {
        advertiser?.shutdown()
        advertiser = null
        client.close()
        super.onDestroy()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        when (requestCode) {
            REQ_SEND_FILE -> copySendFile(uri)
            REQ_RECEIVE_TREE -> {
                if (Saf.persistTree(this, uri)) {
                    receiveTree = uri
                    prefs.edit().putString(PREF_RECEIVE_TREE, uri.toString()).apply()
                    model.onUnsolicitedError("save folder: $uri")
                } else {
                    model.onUnsolicitedError("the folder grant could not be persisted")
                }
                render()
            }
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_BLUETOOTH) return
        val granted = grantResults.isNotEmpty() &&
            grantResults.all { it == PackageManager.PERMISSION_GRANTED }
        if (!granted) {
            shareAfterPermission = false
            model.onCommandError("permission", "Bluetooth advertising permission was denied")
            render()
        } else if (shareAfterPermission) {
            shareAfterPermission = false
            startSharing()
        }
    }

    private fun buildChrome() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val title = TextView(this).apply {
            text = "OpenAWDL"
            textSize = 22f
            setPadding(24, 24, 24, 4)
            gravity = Gravity.START
        }
        statusView = TextView(this).apply {
            textSize = 14f
            setPadding(24, 0, 24, 8)
            text = "starting"
        }
        nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(16, 0, 16, 8)
        }
        val navScroll = HorizontalScrollView(this).apply { addView(nav) }
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 8, 24, 24)
        }
        val contentScroll = ScrollView(this).apply {
            addView(content)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }
        root.addView(title)
        root.addView(statusView)
        root.addView(navScroll)
        root.addView(contentScroll)
        setContentView(root)
        for (target in Screen.entries) {
            nav.addView(
                button(label(target)) {
                    screen = target
                    render()
                },
            )
        }
    }

    private fun render() {
        statusView.text = model.state.status
        content.removeAllViews()
        when (screen) {
            Screen.COMPAT -> content.addView(compatScreen())
            Screen.DISCOVERY -> content.addView(discoveryScreen())
            Screen.SEND -> content.addView(sendScreen())
            Screen.RECEIVE -> content.addView(receiveScreen())
            Screen.PROGRESS -> content.addView(progressScreen())
            Screen.DIAGNOSTICS -> content.addView(diagnosticsScreen())
        }
    }

    // ---- screens -----------------------------------------------------------

    private fun compatScreen(): View {
        val box = column()
        box.addView(heading("Device compatibility"))
        box.addView(
            paragraph(
                "Root and the patched OpenAWDL kernel are required: AWDL monitor TX " +
                    "uses kernel patch 0002. Sharing turns Android Wi-Fi off; the phone " +
                    "drops its Wi-Fi network for the session.",
            ),
        )
        val report = model.state.compat
        box.addView(
            paragraph(
                if (report.model.isEmpty()) {
                    "Not checked yet."
                } else {
                    "Model: ${report.model}\n" +
                        "Root: ${yes(report.root)}\n" +
                        "Kernel patch: ${yes(report.kernelPatch)}\n" +
                        "Bluetooth adapter: ${yes(report.bluetooth)}\n" +
                        if (report.kernelVersion.isNotEmpty()) "Kernel: ${report.kernelVersion}\n" else ""
                },
            ),
        )
        if (report.params.isNotEmpty()) {
            box.addView(heading("awdl_* module parameters"))
            report.params.forEach { (key, value) ->
                box.addView(paragraph("$key = ${value ?: "absent"}"))
            }
        }
        report.warnings.forEach { box.addView(paragraph("Warning: $it")) }
        box.addView(button("Run compatibility check") { runCompat() })
        box.addView(paragraph("Backend binary: ${BackendConfig.DEFAULT_BINARY}"))
        return box
    }

    private fun discoveryScreen(): View {
        val box = column()
        box.addView(heading("AirDrop discovery"))
        box.addView(
            paragraph(
                "Sharing is explicit. It starts the AirDrop BLE advertisement and the " +
                    "AWDL session, and stops both when you stop or leave this screen.",
            ),
        )
        val freqRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for (freq in BackendConfig.CHANNELS) {
            freqRow.addView(
                button((if (freq == chosenFreq) "* " else "") + "$freq MHz") {
                    chosenFreq = freq
                    render()
                },
            )
        }
        box.addView(freqRow)
        box.addView(
            paragraph(
                when (model.state.phase) {
                    SessionPhase.SHARING -> "Sharing on ${model.state.freq ?: chosenFreq} MHz"
                    SessionPhase.STARTING -> "Starting..."
                    SessionPhase.STOPPING -> "Stopping..."
                    SessionPhase.STOPPED -> "Not sharing"
                },
            ),
        )
        box.addView(button(if (model.state.sharing) "Stop sharing" else "Start sharing") {
            if (model.state.sharing) stopSharing() else requestSharing()
        })
        box.addView(button("Browse for receivers") { browse() })
        if (model.state.peers.isEmpty()) {
            box.addView(paragraph("No receivers found yet."))
        } else {
            model.state.peers.forEach { peer ->
                box.addView(
                    paragraph(
                        "${peer.instance}\n${peer.addr ?: peer.host ?: "no address"}" +
                            (peer.port?.let { ":$it" } ?: ""),
                    ),
                )
            }
        }
        return box
    }

    private fun sendScreen(): View {
        val box = column()
        box.addView(heading("Send file"))
        box.addView(paragraph("The selected document is copied into the app's own send directory; the backend only receives its file id."))
        box.addView(button("Choose file") {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivityForResult(intent, REQ_SEND_FILE)
        })
        box.addView(paragraph("Selected: ${model.state.sendFileName ?: "none"}"))
        box.addView(heading("Receiver"))
        if (model.state.peers.isEmpty()) {
            box.addView(paragraph("Browse on the discovery screen first."))
        } else {
            model.state.peers.forEach { peer ->
                box.addView(
                    button((if (peer == model.state.selectedPeer) "* " else "") + peer.instance) {
                        model.onPeerSelected(peer)
                        render()
                    },
                )
            }
        }
        val canSend = model.state.sendFileId != null && model.state.selectedPeer?.addr != null
        box.addView(button("Send") { sendSelected() }.apply { isEnabled = canSend })
        box.addView(
            paragraph(
                "Android-to-Mac AirDrop send is blocked in this phase: the Mac publishes " +
                    "no _airdrop._tcp listener on awdl0 until it hears an AirDrop BLE " +
                    "advertisement. The backend returns a clear send_not_available error.",
            ),
        )
        return box
    }

    private fun receiveScreen(): View {
        val box = column()
        box.addView(heading("Receive"))
        box.addView(
            paragraph(
                "Save folder: ${receiveTree ?: "not chosen (files stay staged in the app)"}",
            ),
        )
        box.addView(button("Choose save folder") {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                addFlags(
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                        Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
                )
            }
            startActivityForResult(intent, REQ_RECEIVE_TREE)
        })
        box.addView(paragraph("Receiving at: ${model.state.receiveAddr ?: "not started"}"))
        box.addView(button("Start receiving") { startReceiving() }.apply {
            isEnabled = model.state.sharing && model.state.receiveAddr == null
        })
        box.addView(button("Move staged files to the save folder") { moveStaged() })

        val pending = model.state.pending
        if (pending == null) {
            box.addView(heading("No request pending"))
        } else {
            box.addView(heading("Incoming request ${pending.id}"))
            box.addView(
                paragraph(
                    "From: ${pending.sender.ifEmpty { "unknown" }} (${pending.model})\n" +
                        "UNVERIFIED sender name (Everyone mode)\n" +
                        "Peer: ${pending.peer}\n" +
                        "Offered: ${pending.offered?.let { "$it bytes" } ?: "unknown"}\n" +
                        "/Ask sha256: ${pending.sha256}",
                ),
            )
            pending.files.forEach { file ->
                box.addView(
                    paragraph(
                        "- ${file.name} (${file.bytes?.let { "$it bytes" } ?: "size unknown"})" +
                            if (file.directory) " [directory]" else "",
                    ),
                )
            }
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(button("Accept") { answer(pending.id, true) })
            row.addView(button("Decline") { answer(pending.id, false) })
            box.addView(row)
        }
        return box
    }

    private fun progressScreen(): View {
        val box = column()
        box.addView(heading("Transfers"))
        if (model.state.transfers.isEmpty()) {
            box.addView(paragraph("No transfers yet."))
        }
        model.state.transfers.sortedBy { it.id }.forEach { transfer ->
            box.addView(paragraph("Transfer ${transfer.id} (${transfer.phase})"))
            val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                max = 1000
                progress = ((transfer.fraction ?: 0.0) * 1000).toInt()
            }
            box.addView(bar)
            box.addView(
                paragraph(
                    "${transfer.received} / ${transfer.total ?: "?"} bytes" +
                        (transfer.error?.let { "\nError: $it" } ?: ""),
                ),
            )
            transfer.files.forEach { file ->
                box.addView(paragraph("- ${file.name} (${file.bytes} bytes) sha256 ${file.sha256}"))
            }
            if (transfer.phase == TransferPhase.RUNNING) {
                box.addView(button("Cancel transfer") { cancel(transfer.id) })
            }
        }
        return box
    }

    private fun diagnosticsScreen(): View {
        val box = column()
        box.addView(heading("Diagnostics"))
        box.addView(button("Refresh diagnostics") { refreshDiagnostics() })
        box.addView(button("Reconnect backend") { reconnect() })
        val diag = model.state.diagnostics
        box.addView(
            paragraph(
                "Backend: ${if (model.state.backendConnected) "connected" else "not connected"}\n" +
                    "Session: ${diag.state ?: model.state.phase.name.lowercase()}\n" +
                    "Uptime: ${diag.uptimeSecs} s\n" +
                    "Receiving: ${diag.receiving ?: "no"}\n" +
                    "Pending requests: ${diag.pendingRequests}",
            ),
        )
        if (diag.counters.isNotEmpty()) {
            box.addView(heading("Counters"))
            diag.counters.toSortedMap().forEach { (key, value) ->
                box.addView(paragraph("$key = $value"))
            }
        }
        box.addView(heading("Last errors"))
        val errors = (diag.lastErrors + model.state.errors).takeLast(30)
        if (errors.isEmpty()) {
            box.addView(paragraph("None."))
        } else {
            errors.forEach { box.addView(paragraph(it)) }
        }
        return box
    }

    // ---- commands ----------------------------------------------------------

    private fun runCompat() {
        client.command({ id -> Protocol.compatCheck(id) }) { reply ->
            if (reply.ok) {
                model.onCompat(Protocol.compatReport(reply.result))
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun requestSharing() {
        if (!hasBluetoothPermissions()) {
            shareAfterPermission = true
            val permissions = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                arrayOf(
                    Manifest.permission.BLUETOOTH_ADVERTISE,
                    Manifest.permission.BLUETOOTH_CONNECT,
                )
            } else {
                emptyArray()
            }
            if (permissions.isNotEmpty()) {
                requestPermissions(permissions, REQ_BLUETOOTH)
                return
            }
        }
        startSharing()
    }

    private fun startSharing() {
        model.onRequestStart(chosenFreq)
        render()
        beginBle()
        client.command({ id -> Protocol.sessionStart(id, chosenFreq) }) { reply ->
            if (reply.ok) {
                startReceiving()
            } else {
                stopBle()
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun stopSharing() {
        model.onRequestStop()
        render()
        stopBle()
        client.command({ id -> Protocol.sessionStop(id) }) { reply ->
            if (!reply.ok) model.onCommandError(reply.error, reply.detail)
            render()
        }
    }

    private fun startReceiving() {
        client.command({ id -> Protocol.receiveStart(id) }) { reply ->
            if (reply.ok) {
                val addr = reply.result?.get("addr")?.takeIf { !it.isJsonNull }?.asString
                model.onSession(
                    BackendEvent.State(
                        state = "receiving",
                        freq = null,
                        ifname = null,
                        reason = null,
                        addr = addr,
                    ),
                )
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun browse() {
        client.command({ id -> Protocol.browse(id) }) { reply ->
            if (reply.ok) {
                model.onPeers(Protocol.peers(reply.result))
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun sendSelected() {
        val fileId = model.state.sendFileId ?: return
        val peer = model.state.selectedPeer?.addr ?: return
        client.command({ id -> Protocol.send(id, peer, listOf(fileId)) }) { reply ->
            if (reply.ok) {
                model.onUnsolicitedError("send accepted")
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun answer(requestId: Long, accept: Boolean) {
        client.command({ id -> Protocol.answer(id, requestId, accept) }) { reply ->
            if (reply.ok) {
                model.onAnswered(requestId, accept)
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun cancel(transferId: Long) {
        client.command({ id -> Protocol.cancel(id, transferId) }) { reply ->
            if (reply.ok) {
                model.onCancelled(transferId)
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun refreshDiagnostics() {
        client.command({ id -> Protocol.diagnostics(id) }) { reply ->
            if (reply.ok) {
                model.onDiagnostics(Protocol.diagnostics(reply.result))
            } else {
                model.onCommandError(reply.error, reply.detail)
            }
            render()
        }
    }

    private fun reconnect() {
        client.close()
        model.onBackendConnected(false)
        val ok = client.start()
        model.onBackendConnected(ok)
        if (!ok) model.onCommandError("backend", "su -c ${BackendConfig.DEFAULT_BINARY} failed")
        render()
    }

    private fun copySendFile(uri: Uri) {
        model.onUnsolicitedError("copying the selected file...")
        render()
        Thread {
            val result = Saf.copyToOwnDirectory(this, uri, File(filesDir, "send"))
            main.post {
                if (result == null) {
                    model.onCommandError("file", "could not copy the selected document")
                } else {
                    model.onSendFile(result.second, result.first.name)
                }
                render()
            }
        }.start()
    }

    // ---- backend events ----------------------------------------------------

    private val backendListener = object : BackendClient.Listener {
        override fun onEvent(event: BackendEvent) {
            handleEvent(event)
        }

        override fun onExit(code: Int) {
            model.onBackendConnected(false)
            stopBle()
            model.onUnsolicitedError("backend exited with code $code")
            render()
        }

        override fun onStderr(line: String) {
            if (line.isBlank()) return
            model.onStderr(line)
            if (screen == Screen.DIAGNOSTICS) render()
        }
    }

    private fun handleEvent(event: BackendEvent) {
        when (event) {
            is BackendEvent.State -> {
                model.onSession(event)
                if (event.state == "stopped") stopBle()
                render()
            }
            is BackendEvent.Request -> {
                model.onRequest(event)
                screen = Screen.RECEIVE
                render()
            }
            is BackendEvent.Progress -> {
                model.onProgress(event.transferId, event.received, event.total)
                if (screen == Screen.PROGRESS) render()
            }
            is BackendEvent.Done -> {
                model.onDone(event.transferId, event.files)
                deliverReceived(event)
                render()
            }
            is BackendEvent.Error -> {
                if (event.transferId != null) {
                    model.onFailed(event.transferId, event.message)
                } else {
                    model.onUnsolicitedError(event.message)
                }
                render()
            }
            is BackendEvent.Discovered -> {
                model.onUnsolicitedError("discovered by ${event.sender} (${event.peer})")
                render()
            }
            is BackendEvent.File -> {
                // The done event carries the same list for the final screen.
            }
            is BackendEvent.Urls -> {
                model.onUnsolicitedError("sender offered ${event.urls.size} link(s); not opened")
                render()
            }
            is BackendEvent.Reply -> {
                // Unmatched replies are for a timed-out or unknown request.
            }
            is BackendEvent.Unknown -> {
                model.onUnsolicitedError("unknown backend event ${event.name}")
                render()
            }
        }
    }

    private fun moveStaged() {
        val staged = File(filesDir, "receive").listFiles()?.map { it.name }.orEmpty()
        if (staged.isEmpty()) {
            model.onUnsolicitedError("nothing staged to move")
            render()
            return
        }
        copyStaged(staged)
    }

    private fun deliverReceived(event: BackendEvent.Done) {
        copyStaged(event.paths)
    }

    private fun copyStaged(paths: List<String>) {
        val tree = receiveTree
        if (tree == null) {
            model.onUnsolicitedError("received ${paths.size} item(s); choose a save folder to move them")
            render()
            return
        }
        Thread {
            val failures = mutableListOf<String>()
            for (path in paths) {
                val source = File(File(filesDir, "receive"), path)
                if (!source.exists()) {
                    failures.add("$path is missing from the staging directory")
                    continue
                }
                try {
                    Saf.copyToTree(this, tree, source)
                    source.deleteRecursively()
                } catch (e: Exception) {
                    failures.add("${source.name}: ${e.message}")
                }
            }
            main.post {
                if (failures.isEmpty()) {
                    model.onUnsolicitedError("saved ${paths.size} item(s) to the chosen folder")
                } else {
                    failures.forEach(model::onUnsolicitedError)
                }
                render()
            }
        }.start()
    }

    // ---- BLE ---------------------------------------------------------------

    private fun beginBle() {
        stopBle()
        val adv = AirDropAdvertiser(this) { state, detail ->
            model.onUnsolicitedError("BLE ${state.name.lowercase()}: $detail")
            if (screen == Screen.DISCOVERY) render()
        }
        advertiser = adv
        if (!adv.start(BLE_SECONDS)) {
            model.onCommandError("ble", "AirDrop BLE advertising did not start: ${adv.reason}")
        }
    }

    private fun stopBle() {
        advertiser?.let { adv ->
            adv.stop("sharing stopped")
            adv.shutdown()
        }
        advertiser = null
    }

    private fun hasBluetoothPermissions(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
        return checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE) ==
            PackageManager.PERMISSION_GRANTED &&
            checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) ==
            PackageManager.PERMISSION_GRANTED
    }

    // ---- small view helpers ------------------------------------------------

    private fun column() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        )
    }

    private fun heading(text: String) = TextView(this).apply {
        this.text = text
        textSize = 18f
        setPadding(0, 24, 0, 8)
    }

    private fun paragraph(text: String) = TextView(this).apply {
        this.text = text
        textSize = 14f
        setPadding(0, 6, 0, 6)
        setTextIsSelectable(true)
    }

    private fun button(text: String, onClick: () -> Unit) = Button(this).apply {
        this.text = text
        isAllCaps = false
        setOnClickListener {
            try {
                onClick()
            } catch (e: Exception) {
                Toast.makeText(this@MainActivity, e.message, Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun yes(value: Boolean) = if (value) "yes" else "NO"

    private fun label(target: Screen) = when (target) {
        Screen.COMPAT -> "Compatibility"
        Screen.DISCOVERY -> "Discovery"
        Screen.SEND -> "Send"
        Screen.RECEIVE -> "Receive"
        Screen.PROGRESS -> "Progress"
        Screen.DIAGNOSTICS -> "Diagnostics"
    }

    companion object {
        private const val REQ_SEND_FILE = 1001
        private const val REQ_RECEIVE_TREE = 1002
        private const val REQ_BLUETOOTH = 1003
        private const val BLE_SECONDS = 3600
        private const val PREF_RECEIVE_TREE = "receive_tree"
    }
}
