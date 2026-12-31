package com.anomaly.deadbolt.core

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.ptr.LongByReference
import org.json.JSONObject

/**
 * The Blood core (`pkg/db_ffi`, `libdeadbolt_core.so`) through JNA.
 *
 * - [mobile]: the device API (`dbf_mobile_call`, `pkg/db_mobile`): this device's keyring,
 *   vaults, items, sync and pairing. One JSON request in, a parked JSON response out.
 * - [call]: the stateless engine (`dbf_call`): TOTP, templates, import parsing.
 */
object Core {
    @Suppress("FunctionName")
    private interface Lib : Library {
        fun dbf_version(): Int
        fun dbf_call(req: ByteArray, reqLen: Long, out: ByteArray, outLen: Long, written: LongByReference): Int
        fun dbf_mobile_version(): Int
        fun dbf_mobile_call(req: ByteArray, reqLen: Long): Long
        fun dbf_response_len(resp: Long): Long
        fun dbf_response_take(resp: Long, out: ByteArray, outLen: Long): Long
        fun dbf_response_free(resp: Long)
        fun blood_thread_enter(): Int
        fun blood_last_trap_code(): Int
    }

    const val ABI_VERSION = 1
    const val MOBILE_VERSION = 0x00010000
    private const val OK = 0
    private const val BUFFER_TOO_SMALL = 2

    private val lib: Lib by lazy {
        val loaded = Native.load("deadbolt_core", Lib::class.java)
        check(loaded.dbf_version() == ABI_VERSION) { "deadbolt core ABI mismatch" }
        check(loaded.dbf_mobile_version() ushr 16 == MOBILE_VERSION ushr 16) { "deadbolt mobile ABI mismatch" }
        loaded
    }

    private val entered = ThreadLocal.withInitial { false }

    private fun enter(): Lib {
        val l = lib
        if (!entered.get()) {
            l.blood_thread_enter()
            entered.set(true)
        }
        return l
    }

    /** Runs a device op and returns its `result` (any JSON value), or throws [MobileException]. */
    fun mobile(op: String, fields: Map<String, Any?> = emptyMap()): Any? {
        val req = JSONObject()
        req.put("op", op)
        for ((k, v) in fields) if (v != null) req.put(k, v)
        val l = enter()
        val bytes = req.toString().toByteArray(Charsets.UTF_8)
        val handle = try { l.dbf_mobile_call(bytes, bytes.size.toLong()) } finally { bytes.fill(0) }
        val trap = l.blood_last_trap_code()
        if (trap != 0) throw MobileException.Internal("deadbolt core trapped ($trap)")
        if (handle == 0L) throw MobileException.Internal("deadbolt core is out of response slots")
        val out = ByteArray(l.dbf_response_len(handle).toInt())
        try {
            val n = l.dbf_response_take(handle, out, out.size.toLong())
            if (n < 0) {
                l.dbf_response_free(handle)
                throw MobileException.Internal("deadbolt core returned $n")
            }
            val res = JSONObject(String(out, 0, n.toInt(), Charsets.UTF_8))
            if (!res.optBoolean("ok", false)) {
                val err = res.optJSONObject("error")
                throw MobileException.of(err?.optString("code", "") ?: "", err?.optString("message", "") ?: "core error")
            }
            return res.opt("result").takeIf { it != JSONObject.NULL }
        } finally {
            out.fill(0)
        }
    }

    /** Runs a stateless engine op and returns the response, or throws [MobileException]. */
    fun call(op: String, fields: Map<String, Any?> = emptyMap()): JSONObject {
        val req = JSONObject()
        req.put("op", op)
        for ((k, v) in fields) if (v != null) req.put(k, v)
        val res = raw(req)
        if (!res.optBoolean("ok", false)) throw MobileException.from(res.optString("error", "core error"))
        return res
    }

    private fun raw(req: JSONObject): JSONObject {
        val l = enter()
        val bytes = req.toString().toByteArray(Charsets.UTF_8)
        var out = ByteArray(4096)
        val written = LongByReference(0)
        try {
            var rc = l.dbf_call(bytes, bytes.size.toLong(), out, out.size.toLong(), written)
            if (rc == BUFFER_TOO_SMALL) {
                out.fill(0)
                out = ByteArray(written.value.toInt())
                rc = l.dbf_call(bytes, bytes.size.toLong(), out, out.size.toLong(), written)
            }
            val trap = l.blood_last_trap_code()
            if (trap != 0) throw MobileException.Internal("deadbolt core trapped ($trap)")
            if (rc != OK) throw MobileException.Internal("deadbolt core returned $rc")
            return JSONObject(String(out, 0, written.value.toInt(), Charsets.UTF_8))
        } finally {
            bytes.fill(0)
            out.fill(0)
        }
    }
}
