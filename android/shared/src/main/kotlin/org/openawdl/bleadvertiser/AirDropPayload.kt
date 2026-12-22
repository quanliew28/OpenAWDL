package org.openawdl.bleadvertiser

/**
 * Apple's AirDrop BLE advertisement (Apple Continuity TLV type 0x05).
 *
 * [anonymous] returns the manufacturer-specific *value* only, i.e. the bytes
 * Android's `AdvertiseData.Builder.addManufacturerData(0x004C, value)` places
 * after the two-byte little-endian company ID. Version 3 is 20 bytes:
 *
 * ```
 * 05 12 | 40 | tag[3] | 00 00 00 00 | 03 | hash[8] | 00
 * type len  ^     ^         reserved  ^  4 x 2-byte  ^
 *           |     random per-session tag   SHA-256 prefixes
 *           reserved byte 0x40
 * ```
 *
 * Every contact hash is zero: a sender with no Apple identity advertises
 * "no contact match", which wakes a receiver in Everyone mode and can never
 * match (or impersonate) a contact in Contacts Only mode.
 *
 * Version 1 is the older layout: eight zero bytes, `0x01`, the same four
 * hashes, and a trailing zero.
 */
object AirDropPayload {
    /** Apple's Bluetooth SIG company identifier. */
    const val APPLE_COMPANY_ID = 0x004C

    const val TLV_TYPE = 0x05
    const val TLV_LENGTH = 0x12
    const val VERSION_1 = 0x01
    const val VERSION_3 = 0x03

    /** Total manufacturer-data value size (TLV header + 18-byte payload). */
    const val SIZE = 20

    private const val RESERVED_V3 = 0x40
    private const val TRAILER = 0x00

    /**
     * Builds a 20-byte anonymous AirDrop manufacturer-data value.
     *
     * @param tag three random bytes, used with version 3; ignored by version 1
     * @param version [VERSION_3] (current Apple devices) or [VERSION_1]
     */
    fun anonymous(tag: ByteArray, version: Int = VERSION_3): ByteArray {
        require(tag.size == 3) { "tag must be 3 bytes" }

        val out = ByteArray(SIZE)
        out[0] = TLV_TYPE.toByte()
        out[1] = TLV_LENGTH.toByte()

        when (version) {
            VERSION_3 -> {
                out[2] = RESERVED_V3.toByte()
                tag.copyInto(out, destinationOffset = 3)
                // out[6..9] are the four reserved zero bytes.
                out[10] = VERSION_3.toByte()
            }

            VERSION_1 -> {
                // Payload offsets 0..7 (out[2..9]) stay zero; version 1
                // occupies payload offset 8 (out[10]), as in version 3.
                out[10] = VERSION_1.toByte()
            }

            else -> throw IllegalArgumentException("version must be 1 or 3")
        }

        // The four 2-byte hashes (out[11..18] for both versions) stay zero:
        // no identifier is ever derived or transmitted.
        out[19] = TRAILER.toByte()
        return out
    }
}
