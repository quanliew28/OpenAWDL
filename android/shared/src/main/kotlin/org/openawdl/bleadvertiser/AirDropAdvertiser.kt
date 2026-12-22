package org.openawdl.bleadvertiser

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.security.SecureRandom

/**
 * Runs one explicit AirDrop BLE advertising session.
 *
 * UI-free on purpose: the main app can reuse this class by source. All
 * callbacks are delivered on the main thread, so the listener may touch views
 * directly.
 */
class AirDropAdvertiser(
    context: Context,
    private val listener: Listener? = null,
) {
    fun interface Listener {
        fun onState(state: AdvSession.State, detail: String)
    }

    private val appContext = context.applicationContext
    private val handler = Handler(Looper.getMainLooper())
    private val session = AdvSession()
    private val random = SecureRandom()

    private var advertiser: BluetoothLeAdvertiser? = null
    private var timeout: Runnable? = null
    private var connectable = false
    private var closed = false

    val state: AdvSession.State
        get() = session.state

    val reason: String
        get() = session.reason

    /**
     * Starts advertising for [seconds], or rejects a second concurrent start.
     *
     * The session always ends in [AdvSession.State.STOPPED] on stop, timeout,
     * a platform failure, or an adapter-side stop.
     */
    fun start(
        seconds: Int,
        connectable: Boolean = false,
        version: Int = AirDropPayload.VERSION_3,
    ): Boolean {
        if (!session.start()) {
            Log.i(TAG, "ADV start rejected state=${session.state}")
            return false
        }

        this.connectable = connectable
        val tag = ByteArray(3).also(random::nextBytes)
        val payload = AirDropPayload.anonymous(tag, version)
        Log.i(
            TAG,
            "ADV start requested seconds=$seconds connectable=$connectable " +
                "version=$version payload=${hex(payload)} tag=${hex(tag)}",
        )

        val adapter = try {
            appContext.getSystemService(BluetoothManager::class.java)?.adapter
        } catch (e: SecurityException) {
            fail(-5, "BLUETOOTH_CONNECT denied: ${e.message}")
            return false
        }

        if (adapter == null) {
            fail(-2, "no Bluetooth adapter")
            return false
        }

        val enabled = try {
            adapter.isEnabled
        } catch (e: SecurityException) {
            fail(-5, "BLUETOOTH_CONNECT denied: ${e.message}")
            return false
        }

        if (!enabled) {
            fail(-2, "Bluetooth is off")
            return false
        }

        val adv = try {
            adapter.bluetoothLeAdvertiser
        } catch (e: SecurityException) {
            fail(-5, "BLUETOOTH_ADVERTISE denied: ${e.message}")
            return false
        }

        if (adv == null) {
            fail(-3, "LE advertising is not supported")
            return false
        }
        advertiser = adv

        val parameters = AdvertisingSetParameters.Builder()
            // AirDrop's 20-byte value plus the two-byte company ID and the AD
            // header is 24 bytes; it fits the 31-byte legacy payload.
            .setLegacyMode(true)
            .setConnectable(connectable)
            // Legacy non-directed connectable advertising must also be
            // scannable (ADV_IND); non-connectable stays ADV_NONCONN_IND.
            .setScannable(connectable)
            // 160 * 0.625 ms = 100 ms, Apple's observed interval (BLE-5).
            .setInterval(AdvertisingSetParameters.INTERVAL_LOW)
            .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_HIGH)
            .build()

        val data = AdvertiseData.Builder()
            // Android inserts the company ID (0x4C 0x00) itself.
            .addManufacturerData(AirDropPayload.APPLE_COMPANY_ID, payload)
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .build()

        try {
            adv.startAdvertisingSet(
                parameters,
                data,
                null,
                null,
                null,
                0,
                0,
                callback,
                handler,
            )
        } catch (e: Exception) {
            fail(-4, "startAdvertisingSet threw: $e")
            return false
        }

        val timer = Runnable { stop("timeout") }
        timeout = timer
        handler.postDelayed(timer, seconds.coerceAtLeast(1) * 1000L)
        notifyListener()
        return true
    }

    /** Stops a starting or running session. A second stop is a no-op. */
    fun stop(reason: String) {
        if (!session.active) return
        cancelTimeout()
        if (!session.stop(reason)) return

        Log.i(TAG, "ADV stopped $reason")
        stopAdvertisingSet()
        notifyListener()
    }

    /** Stops and releases handlers; call from the Activity's onDestroy. */
    fun shutdown() {
        stop("destroy")
        cancelTimeout()
        handler.removeCallbacksAndMessages(null)
        closed = true
    }

    private val callback = object : AdvertisingSetCallback() {
        override fun onAdvertisingSetStarted(
            set: AdvertisingSet?,
            txPower: Int,
            status: Int,
        ) {
            if (status != ADVERTISE_SUCCESS) {
                fail(status, statusName(status))
                return
            }
            if (set == null) {
                fail(-6, "callback returned no advertising set")
                return
            }

            // A stop can arrive while the platform is still starting the set.
            if (!session.started()) {
                Log.i(TAG, "ADV start ok tx=$txPower, stopping for '${session.reason}'")
                stopAdvertisingSet()
                return
            }

            Log.i(
                TAG,
                "ADV start ok tx=$txPower connectable=$connectable interval=100ms",
            )
            notifyListener()
        }

        override fun onAdvertisingSetStopped(set: AdvertisingSet?) {
            if (session.stoppedExternally()) {
                cancelTimeout()
                Log.i(TAG, "ADV stopped adapter")
                notifyListener()
            }
        }

        override fun onAdvertisingEnabled(
            set: AdvertisingSet?,
            enable: Boolean,
            status: Int,
        ) {
            // The controller ended an active set on its own (adapter reset,
            // duration). stop() above already handles our own stops.
            if (!enable && session.active) {
                stop("controller")
            }
        }
    }

    private fun fail(code: Int, detail: String) {
        cancelTimeout()
        if (session.failed(code)) {
            Log.i(TAG, "ADV start failed $code ($detail)")
            notifyListener()
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopAdvertisingSet() {
        val adv = advertiser ?: return
        try {
            adv.stopAdvertisingSet(callback)
        } catch (e: Exception) {
            Log.i(TAG, "ADV stop call failed: $e")
        }
    }

    private fun cancelTimeout() {
        timeout?.let { handler.removeCallbacks(it) }
        timeout = null
    }

    private fun notifyListener() {
        if (!closed) listener?.onState(session.state, session.reason)
    }

    private fun statusName(status: Int): String = when (status) {
        AdvertisingSetCallback.ADVERTISE_FAILED_DATA_TOO_LARGE -> "data too large"
        AdvertisingSetCallback.ADVERTISE_FAILED_TOO_MANY_ADVERTISERS -> "too many advertisers"
        AdvertisingSetCallback.ADVERTISE_FAILED_ALREADY_STARTED -> "already started"
        AdvertisingSetCallback.ADVERTISE_FAILED_INTERNAL_ERROR -> "internal error"
        AdvertisingSetCallback.ADVERTISE_FAILED_FEATURE_UNSUPPORTED -> "unsupported"
        else -> "unknown status"
    }

    companion object {
        /** Logcat tag; all required lines start with `ADV `. */
        const val TAG = "AirDropAdv"

        private fun hex(bytes: ByteArray): String =
            bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }
}
