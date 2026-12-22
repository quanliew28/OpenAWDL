package org.openawdl.app

import android.os.Handler
import android.os.Looper
import android.util.Log
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Starts and talks to the privileged Rust backend.
 *
 * The backend is `su -c "<binary> --stdio --root <app files dir>"`: the UI
 * process stays unprivileged, and the only channel is that child's
 * stdin/stdout. There is no socket and no Binder service to authenticate.
 */
class BackendClient(
    private val binary: String = BackendConfig.DEFAULT_BINARY,
    private val root: File,
    private val listener: Listener,
) {
    interface Listener {
        fun onEvent(event: BackendEvent)
        fun onExit(code: Int)
        fun onStderr(line: String)
    }

    private val handler = Handler(Looper.getMainLooper())
    private val nextId = AtomicLong(1)
    private val pending = ConcurrentHashMap<Long, (BackendEvent.Reply) -> Unit>()
    private val timeouts = ConcurrentHashMap<Long, Runnable>()
    private val exited = AtomicBoolean(false)

    @Volatile
    private var process: Process? = null

    @Volatile
    private var stdin: BufferedWriter? = null

    val running: Boolean
        get() = process?.isAlive == true

    /** Starts the backend; false when `su` or the binary cannot run. */
    fun start(): Boolean {
        if (running) return true
        exited.set(false)
        val command = "$binary --stdio --root ${shellQuote(root.absolutePath)}"
        Log.i(TAG, "starting backend: $command")
        val child = try {
            ProcessBuilder("su", "-c", command)
                .redirectErrorStream(false)
                .start()
        } catch (e: Exception) {
            listener.onStderr("cannot start su: ${e.message}")
            return false
        }
        process = child
        stdin = BufferedWriter(OutputStreamWriter(child.outputStream, StandardCharsets.UTF_8))
        Thread({ readStdout(child) }, "backend-stdout").apply { isDaemon = true }.start()
        Thread({ readStderr(child) }, "backend-stderr").apply { isDaemon = true }.start()
        Thread({ waitFor(child) }, "backend-exit").apply { isDaemon = true }.start()
        return true
    }

    /**
     * Sends one command and routes its reply to [callback]. The encoder gets
     * the next request id. Returns the id, or -1 when the backend is gone.
     */
    fun command(encoder: (Long) -> String, callback: ((BackendEvent.Reply) -> Unit)? = null): Long {
        val id = nextId.getAndIncrement()
        val writer = stdin ?: return -1
        if (callback != null) {
            pending[id] = callback
            val timeout = Runnable {
                val late = pending.remove(id)
                if (late != null) {
                    timeouts.remove(id)
                    late(
                        BackendEvent.Reply(
                            id = id,
                            ok = false,
                            result = null,
                            error = "timeout",
                            detail = "the backend did not answer in 120 s",
                        ),
                    )
                }
            }
            timeouts[id] = timeout
            handler.postDelayed(timeout, REPLY_TIMEOUT_MS)
        }
        return try {
            synchronized(this) {
                writer.write(encoder(id))
                writer.write("\n")
                writer.flush()
            }
            id
        } catch (e: Exception) {
            pending.remove(id)?.let { cb ->
                handler.post {
                    cb(
                        BackendEvent.Reply(
                            id = id,
                            ok = false,
                            result = null,
                            error = "write_failed",
                            detail = e.message ?: "write failed",
                        ),
                    )
                }
            }
            -1
        }
    }

    /** Closes stdin (the backend stops its session on EOF) and reaps su. */
    fun close() {
        try {
            stdin?.close()
        } catch (_: Exception) {
        }
        stdin = null
        val child = process ?: return
        try {
            if (!child.waitFor(3, TimeUnit.SECONDS)) {
                child.destroy()
            }
        } catch (_: Exception) {
            child.destroy()
        }
        process = null
    }

    private fun readStdout(child: Process) {
        try {
            BufferedReader(InputStreamReader(child.inputStream, StandardCharsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    val event = Protocol.parseEvent(line)
                    if (event == null) {
                        Log.w(TAG, "dropping unparsable backend line: ${line.take(200)}")
                        continue
                    }
                    dispatch(event)
                }
            }
        } catch (e: Exception) {
            if (child.isAlive) listener.onStderr("stdout: ${e.message}")
        }
    }

    private fun readStderr(child: Process) {
        try {
            BufferedReader(InputStreamReader(child.errorStream, StandardCharsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    handler.post { listener.onStderr(line) }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun waitFor(child: Process) {
        val code = try {
            child.waitFor()
        } catch (_: Exception) {
            -1
        }
        process = null
        stdin = null
        if (exited.compareAndSet(false, true)) {
            handler.post { listener.onExit(code) }
        }
    }

    private fun dispatch(event: BackendEvent) {
        if (event is BackendEvent.Reply) {
            val callback = pending.remove(event.id)
            if (callback != null) {
                timeouts.remove(event.id)?.let { handler.removeCallbacks(it) }
                handler.post { callback(event) }
                return
            }
        }
        handler.post { listener.onEvent(event) }
    }

    companion object {
        private const val TAG = "OpenAWDLBackend"
        private const val REPLY_TIMEOUT_MS = 120_000L

        private fun shellQuote(text: String): String =
            "'" + text.replace("'", "'\\''") + "'"
    }
}

object BackendConfig {
    /**
     * Where the developer pushes the cross-built binary (see README). A production
     * app would extract a signed binary from its own native library dir.
     */
    const val DEFAULT_BINARY = "/data/local/tmp/awdl-lab"

    /** Frequencies offered on the discovery screen (5 GHz AWDL channels). */
    val CHANNELS = listOf(5745, 5775, 5180)
}
