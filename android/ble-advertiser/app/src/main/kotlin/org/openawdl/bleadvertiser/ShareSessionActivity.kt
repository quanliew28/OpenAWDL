package org.openawdl.bleadvertiser

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Explicit, visible lab session: request Bluetooth advertise/connect
 * permissions, start advertising, show state, and stop.
 *
 * ```
 * adb shell am start -n org.openawdl.bleadvertiser/.ShareSessionActivity \
 *   --ei seconds 60 [--ez connectable false] [--ei version 3]
 * ```
 */
class ShareSessionActivity : Activity(), AirDropAdvertiser.Listener {
    private lateinit var advertiser: AirDropAdvertiser
    private lateinit var statusView: TextView
    private lateinit var stopButton: Button
    private lateinit var startButton: Button

    private var seconds = DEFAULT_SECONDS
    private var connectable = false
    private var version = AirDropPayload.VERSION_3

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        readIntent(intent)
        setContentView(buildUi())

        advertiser = AirDropAdvertiser(this, this)

        if (hasPermissions()) {
            begin()
        } else {
            setStatus("Waiting for Bluetooth permissions…")
            requestPermissions(requiredPermissions(), REQUEST_PERMISSIONS)
        }
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        advertiser.stop("replaced")
        readIntent(intent)
        if (hasPermissions()) {
            begin()
        } else {
            requestPermissions(requiredPermissions(), REQUEST_PERMISSIONS)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQUEST_PERMISSIONS) return

        if (hasPermissions()) {
            begin()
        } else {
            val denied = permissions.filterIndexed { i, _ ->
                grantResults.getOrNull(i) != PackageManager.PERMISSION_GRANTED
            }
            Log.i(AirDropAdvertiser.TAG, "ADV permission denied: ${denied.joinToString()}")
            setStatus("Bluetooth permission denied; nothing is advertised.")
        }
    }

    override fun onDestroy() {
        advertiser.shutdown()
        super.onDestroy()
    }

    override fun onState(state: AdvSession.State, detail: String) {
        when (state) {
            AdvSession.State.IDLE -> setStatus("Idle")
            AdvSession.State.STARTING -> setStatus("Starting advertiser…")
            AdvSession.State.ADVERTISING -> setStatus(
                "Advertising Apple AirDrop BLE (version $version, " +
                    (if (connectable) "connectable" else "non-connectable") +
                    ", ${seconds}s timeout). Press Stop to end the session.",
            )
            AdvSession.State.STOPPED -> setStatus("Stopped: $detail")
        }
        val active = state == AdvSession.State.STARTING || state == AdvSession.State.ADVERTISING
        stopButton.isEnabled = active
        startButton.isEnabled = !active
    }

    private fun begin() {
        if (!hasPermissions()) {
            setStatus("Waiting for Bluetooth permissions…")
            requestPermissions(requiredPermissions(), REQUEST_PERMISSIONS)
            return
        }
        // The listener updates the status and buttons for every outcome.
        advertiser.start(seconds, connectable, version)
    }

    private fun readIntent(intent: Intent?) {
        seconds = (intent?.getIntExtra(EXTRA_SECONDS, DEFAULT_SECONDS) ?: DEFAULT_SECONDS)
            .coerceIn(1, MAX_SECONDS)
        connectable = intent?.getBooleanExtra(EXTRA_CONNECTABLE, false) ?: false
        version = intent?.getIntExtra(EXTRA_VERSION, AirDropPayload.VERSION_3)
            ?: AirDropPayload.VERSION_3
        if (version != AirDropPayload.VERSION_1 && version != AirDropPayload.VERSION_3) {
            version = AirDropPayload.VERSION_3
        }
    }

    private fun hasPermissions(): Boolean =
        requiredPermissions().all {
            checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }

    private fun requiredPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT,
            )
        } else {
            emptyArray()
        }

    private fun buildUi(): ViewGroup {
        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(pad, pad, pad, pad)
        }

        root.addView(
            TextView(this).apply {
                text = "OpenAWDL: explicit AirDrop BLE advertising session"
                textSize = 18f
            },
        )

        statusView = TextView(this).apply {
            text = "Idle"
            textSize = 15f
            setPadding(0, pad, 0, pad)
        }
        root.addView(statusView)

        stopButton = Button(this).apply {
            text = "Stop"
            isEnabled = false
            setOnClickListener { advertiser.stop("cancel") }
        }
        root.addView(stopButton)

        startButton = Button(this).apply {
            text = "Start"
            isEnabled = true
            setOnClickListener {
                begin()
            }
        }
        root.addView(startButton)

        return root
    }

    private fun setStatus(text: String) {
        statusView.text = text
    }

    companion object {
        private const val DEFAULT_SECONDS = 60
        private const val MAX_SECONDS = 3600
        private const val REQUEST_PERMISSIONS = 1
        const val EXTRA_SECONDS = "seconds"
        const val EXTRA_CONNECTABLE = "connectable"
        const val EXTRA_VERSION = "version"
    }
}
