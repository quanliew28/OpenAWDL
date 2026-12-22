package org.openawdl.bleadvertiser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AdvSessionTest {
    @Test
    fun startGoesToStartingThenAdvertising() {
        val session = AdvSession()
        assertEquals(AdvSession.State.IDLE, session.state)
        assertTrue(session.start())
        assertEquals(AdvSession.State.STARTING, session.state)
        assertTrue(session.started())
        assertEquals(AdvSession.State.ADVERTISING, session.state)
        assertTrue(session.active)
    }

    @Test
    fun doubleStartIsRejectedWhileStartingAndAdvertising() {
        val session = AdvSession()
        assertTrue(session.start())
        assertFalse(session.start())
        assertTrue(session.started())
        assertFalse(session.start())
        assertEquals(AdvSession.State.ADVERTISING, session.state)
    }

    @Test
    fun stopEndsInStoppedAndRecordsReason() {
        val session = AdvSession()
        session.start()
        session.started()
        assertTrue(session.stop("cancel"))
        assertEquals(AdvSession.State.STOPPED, session.state)
        assertEquals("cancel", session.reason)
        assertFalse(session.active)
    }

    @Test
    fun stopWhileStartingEndsInStopped() {
        val session = AdvSession()
        session.start()
        assertTrue(session.stop("destroy"))
        assertEquals(AdvSession.State.STOPPED, session.state)
        assertFalse(session.started())
    }

    @Test
    fun timeoutFromAdvertisingAndStartingEndsInStopped() {
        val advertising = AdvSession()
        advertising.start()
        advertising.started()
        assertTrue(advertising.timedOut())
        assertEquals(AdvSession.State.STOPPED, advertising.state)
        assertEquals("timeout", advertising.reason)

        val starting = AdvSession()
        starting.start()
        assertTrue(starting.timedOut())
        assertEquals(AdvSession.State.STOPPED, starting.state)
    }

    @Test
    fun failureEndsInStopped() {
        val session = AdvSession()
        session.start()
        assertTrue(session.failed(1))
        assertEquals(AdvSession.State.STOPPED, session.state)
        assertEquals("failed 1", session.reason)
        assertFalse(session.active)
    }

    @Test
    fun failureAfterStartCannotMoveAStoppedSession() {
        val session = AdvSession()
        session.start()
        session.stop("cancel")
        assertFalse(session.failed(2))
        assertEquals("cancel", session.reason)
    }

    @Test
    fun doubleStopIsANoOp() {
        val session = AdvSession()
        session.start()
        session.started()
        assertTrue(session.stop("cancel"))
        assertFalse(session.stop("destroy"))
        assertEquals("cancel", session.reason)
    }

    @Test
    fun adapterStopEndsInStopped() {
        val session = AdvSession()
        session.start()
        session.started()
        assertTrue(session.stoppedExternally())
        assertEquals(AdvSession.State.STOPPED, session.state)
        assertEquals("adapter", session.reason)
    }

    @Test
    fun aStoppedSessionCanBeStartedAgain() {
        val session = AdvSession()
        session.start()
        session.started()
        session.stop("timeout")
        assertTrue(session.start())
        assertEquals(AdvSession.State.STARTING, session.state)
        assertEquals("", session.reason)
    }

    @Test
    fun startedFromIdleIsRejected() {
        val session = AdvSession()
        assertFalse(session.started())
        assertFalse(session.timedOut())
        assertFalse(session.stop("cancel"))
        assertEquals(AdvSession.State.IDLE, session.state)
    }
}
