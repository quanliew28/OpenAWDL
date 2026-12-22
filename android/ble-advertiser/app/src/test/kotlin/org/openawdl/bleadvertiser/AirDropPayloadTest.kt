package org.openawdl.bleadvertiser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AirDropPayloadTest {
    private fun hex(bytes: ByteArray): String =
        bytes.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) }

    @Test
    fun anonymousVersion3ExactBytes() {
        val payload = AirDropPayload.anonymous(byteArrayOf(0x01, 0x02, 0x03))
        assertEquals(AirDropPayload.SIZE, payload.size)
        assertEquals(
            "05 12 40 01 02 03 00 00 00 00 03 00 00 00 00 00 00 00 00 00",
            hex(payload),
        )
    }

    @Test
    fun anonymousVersion3ZeroTag() {
        val payload = AirDropPayload.anonymous(ByteArray(3))
        assertEquals(
            "05 12 40 00 00 00 00 00 00 00 03 00 00 00 00 00 00 00 00 00",
            hex(payload),
        )
    }

    @Test
    fun anonymousVersion1ExactBytes() {
        val payload = AirDropPayload.anonymous(
            tag = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte()),
            version = AirDropPayload.VERSION_1,
        )
        assertEquals(
            "05 12 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00",
            hex(payload),
        )
    }

    @Test
    fun allFourContactHashesAreZero() {
        val payload = AirDropPayload.anonymous(byteArrayOf(0x10, 0x20, 0x30))
        // Version 3: 4 x 2-byte hashes occupy offsets 11..18.
        assertTrue(payload.copyOfRange(11, 19).all { it == 0.toByte() })

        val v1 = AirDropPayload.anonymous(byteArrayOf(1, 2, 3), AirDropPayload.VERSION_1)
        // Version 1 has the same hash offsets: 11..18.
        assertTrue(v1.copyOfRange(11, 19).all { it == 0.toByte() })
    }

    @Test
    fun tlvHeaderAndFieldsMatchApple() {
        val payload = AirDropPayload.anonymous(byteArrayOf(0x11, 0x22, 0x33))
        assertEquals(AirDropPayload.TLV_TYPE, payload[0].toInt() and 0xFF)
        assertEquals(AirDropPayload.TLV_LENGTH, payload[1].toInt() and 0xFF)
        assertEquals(0x40, payload[2].toInt() and 0xFF)
        assertEquals(0x11, payload[3].toInt() and 0xFF)
        assertEquals(0x22, payload[4].toInt() and 0xFF)
        assertEquals(0x33, payload[5].toInt() and 0xFF)
        assertEquals(0x03, payload[10].toInt() and 0xFF)
        assertEquals(0x00, payload[19].toInt() and 0xFF)
    }

    @Test
    fun legacyAdvertisementFitsIn31Bytes() {
        // AD structure: length + type + 2-byte company ID + 20-byte value.
        val adStructure = 1 + 1 + 2 + AirDropPayload.SIZE
        assertEquals(24, adStructure)
        // Android adds a 3-byte Flags AD when the advertisement is connectable.
        assertTrue(adStructure + 3 <= 31)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsWrongTagLength() {
        AirDropPayload.anonymous(byteArrayOf(1, 2))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsUnknownVersion() {
        AirDropPayload.anonymous(byteArrayOf(1, 2, 3), version = 2)
    }
}
