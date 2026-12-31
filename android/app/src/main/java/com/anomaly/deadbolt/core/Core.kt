package com.anomaly.deadbolt.core

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.ptr.LongByReference
import org.json.JSONObject

/**
 * The Blood vault engine (`pkg/db_ffi`, `libdeadbolt_core.so`) behind one
 * JSON-in / JSON-out call. The engine is stateless: the caller owns storage,
 * randomness and the clock.
 */
object Core {
    @Suppress("FunctionName")
    private interface Lib : Library {
        fun dbf_version(): Int
        fun dbf_call(req: ByteArray, reqLen: Long, out: ByteArray, outLen: Long, written: LongByReference): Int
        fun blood_thread_enter(): Int
        fun blood_last_trap_code(): Int
    }

    const val ABI_VERSION = 1
    private const val OK = 0
    private const val BUFFER_TOO_SMALL = 2

    private val lib: Lib by lazy {
        val loaded = Native.load("deadbolt_core", Lib::class.java)
        check(loaded.dbf_version() == ABI_VERSION) { "deadbolt core ABI mismatch" }
        loaded
    }

    private val entered = ThreadLocal.withInitial { false }

    /** Runs [op] with [fields] and returns the response, or throws [MobileException]. */
    fun call(op: String, fields: Map<String, Any?> = emptyMap()): JSONObject {
        val req = JSONObject()
        req.put("op", op)
        for ((k, v) in fields) if (v != null) req.put(k, v)
        val res = raw(req)
        if (!res.optBoolean("ok", false)) throw MobileException.from(res.optString("error", "core error"))
        return res
    }

    private fun raw(req: JSONObject): JSONObject {
        val l = lib
        if (!entered.get()) {
            l.blood_thread_enter()
            entered.set(true)
        }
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
