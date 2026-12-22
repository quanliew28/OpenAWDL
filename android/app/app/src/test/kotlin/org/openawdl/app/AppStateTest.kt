package org.openawdl.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppStateTest {
    private fun sharing(): AppStateMachine {
        val model = AppStateMachine()
        model.onBackendConnected(true)
        model.onRequestStart(5745)
        model.onSession(
            BackendEvent.State("sharing", 5745, "awdl0", null, null),
        )
        return model
    }

    @Test
    fun starts_and_stops_sharing() {
        val model = AppStateMachine()
        model.onBackendConnected(true)
        assertTrue(model.state.backendConnected)
        model.onRequestStart(5745)
        assertEquals(SessionPhase.STARTING, model.state.phase)
        model.onSession(BackendEvent.State("sharing", 5745, "awdl0", null, null))
        assertEquals(SessionPhase.SHARING, model.state.phase)
        assertTrue(model.state.sharing)
        model.onSession(BackendEvent.State("receiving", null, null, null, "[fe80::1]:8770"))
        assertEquals("[fe80::1]:8770", model.state.receiveAddr)
        model.onSession(BackendEvent.State("stopped", null, null, "by user", null))
        assertEquals(SessionPhase.STOPPED, model.state.phase)
        assertNull(model.state.receiveAddr)
    }

    @Test
    fun a_request_needs_an_explicit_answer() {
        val model = sharing()
        val request = BackendEvent.Request(
            requestId = 3,
            peer = "[fe80::2%7]:5000",
            sender = "Mac",
            model = "MacBook",
            files = listOf(RequestFile("a.txt", 10, false)),
            urls = emptyList(),
            offered = 10,
            sha256 = "abc",
            unverified = true,
        )
        model.onRequest(request)
        val pending = model.state.pending
        assertNotNull(pending)
        assertEquals("Mac", pending!!.sender)
        assertTrue(pending.unverified)

        // No answer yet: the request is still pending and nothing is accepted.
        assertEquals(0, model.state.transfers.size)

        model.onAnswered(3, true)
        assertNull(model.state.pending)
        assertTrue(model.state.status.contains("accepted"))
    }

    @Test
    fun progress_completes_a_transfer() {
        val model = sharing()
        model.onProgress(7, 40, 100)
        val running = model.state.transfers.single()
        assertEquals(0.4, running.fraction!!, 0.0001)

        model.onDone(7, listOf(ReceivedFile("a.txt", 100, "ff")))
        val done = model.state.transfers.single()
        assertEquals(TransferPhase.DONE, done.phase)
        assertEquals(100, done.received)
        assertEquals("ff", done.files.single().sha256)
    }

    @Test
    fun unknown_totals_leave_the_fraction_unset() {
        val model = sharing()
        model.onProgress(1, 12, null)
        assertNull(model.state.transfers.single().fraction)
    }

    @Test
    fun failure_keeps_the_error_for_the_progress_screen() {
        val model = sharing()
        model.onFailed(9, "connection reset")
        val transfer = model.state.transfers.single()
        assertEquals(TransferPhase.FAILED, transfer.phase)
        assertEquals("connection reset", transfer.error)
    }

    @Test
    fun stopping_clears_receiving_but_keeps_history() {
        val model = sharing()
        model.onProgress(1, 1, 2)
        model.onRequest(
            BackendEvent.Request(
                2, "peer", "Mac", "MacBook", emptyList(), emptyList(), null, "x", true,
            ),
        )
        model.onSession(BackendEvent.State("stopped", null, null, null, null))
        assertNull(model.state.pending)
        assertEquals(1, model.state.transfers.size)
    }

    @Test
    fun a_reply_error_resets_a_stuck_start() {
        val model = AppStateMachine()
        model.onRequestStart(5745)
        model.onCommandError("session_start_failed", "no root")
        assertEquals(SessionPhase.STOPPED, model.state.phase)
        assertTrue(model.state.errors.single().contains("no root"))
    }

    @Test
    fun errors_are_bounded() {
        val model = AppStateMachine()
        repeat(40) { model.onStderr("line $it") }
        assertEquals(20, model.state.errors.size)
        assertEquals("line 39", model.state.errors.last())
    }

    @Test
    fun jvm_does_not_need_android_for_the_state_machine() {
        // This test only compiles if AppState.kt holds no Android imports.
        val model = AppStateMachine()
        model.onSendFile("a.txt", "a.txt")
        assertEquals("a.txt", model.state.sendFileId)
        model.onBackendConnected(false)
        assertFalse(model.state.backendConnected)
    }
}
