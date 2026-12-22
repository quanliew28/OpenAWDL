package org.openawdl.bleadvertiser

/**
 * Advertising-session lifecycle, deliberately free of Android types so it is
 * testable on the JVM.
 *
 * ```
 * IDLE --start--> STARTING --started--> ADVERTISING --stop/timeout--> STOPPED
 *                      \--failed(code)----------------------------/
 * ```
 *
 * A start while STARTING or ADVERTISING is rejected (double start). A stopped
 * session may be started again as a new, explicit session.
 */
class AdvSession {
    enum class State { IDLE, STARTING, ADVERTISING, STOPPED }

    var state: State = State.IDLE
        private set

    /** Why the session last stopped; empty until it stops. */
    var reason: String = ""
        private set

    /** True while advertising is starting or running. */
    val active: Boolean
        get() = state == State.STARTING || state == State.ADVERTISING

    /** @return false when a session is already starting or running. */
    fun start(): Boolean {
        if (active) return false
        state = State.STARTING
        reason = ""
        return true
    }

    /** The platform accepted the advertising set. */
    fun started(): Boolean = move(State.STARTING, State.ADVERTISING, "started")

    /** The platform rejected the advertising set with [code]. */
    fun failed(code: Int): Boolean = move(State.STARTING, State.STOPPED, "failed $code")

    /** The session timer expired. */
    fun timedOut(): Boolean {
        if (!active) return false
        state = State.STOPPED
        reason = "timeout"
        return true
    }

    /** Stops a starting or running session; a no-op otherwise. */
    fun stop(reason: String): Boolean {
        if (!active) return false
        state = State.STOPPED
        this.reason = reason
        return true
    }

    /** The platform stopped the set on its own (adapter off, reset). */
    fun stoppedExternally(): Boolean =
        move(State.ADVERTISING, State.STOPPED, "adapter")

    private fun move(from: State, to: State, why: String): Boolean {
        if (state != from) return false
        state = to
        reason = why
        return true
    }
}
