package org.openawdl.app

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolTest {
    @Test
    fun commands_are_one_json_object_with_the_fixed_schema() {
        val start = JsonParser.parseString(Protocol.sessionStart(7, 5745)).asJsonObject
        assertEquals(7L, start["id"].asLong)
        assertEquals("session_start", start["cmd"].asString)
        assertEquals(5745, start["freq"].asInt)

        val send = JsonParser.parseString(
            Protocol.send(8, "fe80::1%7", listOf("a \"quoted\".txt")),
        ).asJsonObject
        assertEquals("fe80::1%7", send["peer"].asString)
        assertEquals("a \"quoted\".txt", send["file_ids"].asJsonArray[0].asString)

        val answer = JsonParser.parseString(Protocol.answer(9, 3, true)).asJsonObject
        assertEquals(3L, answer["request_id"].asLong)
        assertTrue(answer["accept"].asBoolean)

        val cancel = JsonParser.parseString(Protocol.cancel(10, 4)).asJsonObject
        assertEquals(4L, cancel["transfer_id"].asLong)
    }

    @Test
    fun parses_a_reply_and_an_error() {
        val ok = Protocol.parseEvent(
            """{"event":"reply","id":1,"ok":true,"result":{"state":"sharing"}}""",
        ) as BackendEvent.Reply
        assertTrue(ok.ok)
        assertEquals("sharing", ok.result?.get("state")?.asString)

        val bad = Protocol.parseEvent(
            """{"event":"reply","id":2,"ok":false,"error":"not_sharing","detail":"start first"}""",
        ) as BackendEvent.Reply
        assertFalse(bad.ok)
        assertEquals("not_sharing", bad.error)
        assertEquals("start first", bad.detail)
    }

    @Test
    fun parses_state_transitions() {
        val state = Protocol.parseEvent(
            """{"event":"state","state":"sharing","freq":5745,"ifname":"awdl0"}""",
        ) as BackendEvent.State
        assertEquals("sharing", state.state)
        assertEquals(5745, state.freq)
        assertEquals("awdl0", state.ifname)
    }

    @Test
    fun parses_a_request_and_marks_the_sender_unverified() {
        val line = """
            {"event":"request","request_id":5,"peer":"[fe80::1%7]:5000",
             "sender":"Mac","model":"MacBook","sender_id":"aa",
             "files":[{"name":"a.txt","type":"public.data","bytes":12,"directory":false},
                      {"name":"dir","bytes":null,"directory":true}],
             "urls":[],"offered":12,"sha256":"abc","unverified":true}
        """.trimIndent()
        val request = Protocol.parseEvent(line) as BackendEvent.Request
        assertEquals(5L, request.requestId)
        assertEquals("Mac", request.sender)
        assertEquals(2, request.files.size)
        assertEquals(12L, request.files[0].bytes)
        assertNull(request.files[1].bytes)
        assertTrue(request.files[1].directory)
        assertTrue(request.unverified)
    }

    @Test
    fun parses_progress_and_done() {
        val progress = Protocol.parseEvent(
            """{"event":"progress","transfer_id":1,"direction":"receive","received":40,"total":100}""",
        ) as BackendEvent.Progress
        assertEquals(40L, progress.received)
        assertEquals(100L, progress.total)

        val done = Protocol.parseEvent(
            """{"event":"done","transfer_id":1,"ok":true,"paths":["a.txt"],
                "files":[{"name":"a.txt","path":"./a.txt","bytes":3,"sha256":"ff"}]}""",
        ) as BackendEvent.Done
        assertEquals(listOf("a.txt"), done.paths)
        assertEquals("ff", done.files.single().sha256)
    }

    @Test
    fun rejects_garbage_and_reports_unknown_events() {
        assertNull(Protocol.parseEvent("not json"))
        assertNull(Protocol.parseEvent("[]"))
        assertNull(Protocol.parseEvent("""{"event":"reply","id":1}"""))
        assertNull(Protocol.parseEvent("""{"event":"progress","received":1}"""))
        val unknown = Protocol.parseEvent("""{"event":"mystery","x":1}""") as BackendEvent.Unknown
        assertEquals("mystery", unknown.name)
    }

    @Test
    fun decodes_compatibility_and_receiver_lists() {
        val compat = JsonParser.parseString(
            """{"root":true,"kernel_patch":false,"model":"Poco","bluetooth_adapter":true,
                "kernel_version":"6.1","awdl_params":{"awdl_start_variant":"2"},
                "warnings":["root required"]}""",
        ).asJsonObject
        val report = Protocol.compatReport(compat)
        assertTrue(report.root)
        assertFalse(report.kernelPatch)
        assertEquals("Poco", report.model)
        assertEquals("2", report.params["awdl_start_variant"])

        val peers = JsonParser.parseString(
            """{"peers":[{"instance":"Phone._airdrop._tcp.local",
                "host":"phone.local","port":8770,"addr":"fe80::1","flags":50}]}""",
        ).asJsonObject
        val list = Protocol.peers(peers)
        assertEquals(1, list.size)
        assertEquals(8770, list[0].port)

        val diagnostics = JsonParser.parseString(
            """{"state":{"state":"sharing"},"uptime_secs":9,"counters":{"commands":4},
                "last_errors":["one"]}""",
        ).asJsonObject
        val diag = Protocol.diagnostics(diagnostics)
        assertEquals("sharing", diag.state)
        assertEquals(4L, diag.counters["commands"])
        assertEquals(listOf("one"), diag.lastErrors)
    }

    @Test
    fun an_oversized_line_is_not_parsed() {
        val unknown = Protocol.parseEvent("x".repeat(Protocol.MAX_LINE + 1))
        assertEquals("oversized", (unknown as BackendEvent.Unknown).name)
    }
}
