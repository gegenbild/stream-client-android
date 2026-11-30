package com.limelight.nvstream.quic.video

import android.util.Log
import com.limelight.BuildConfig
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/** Opt-in debug trace; codec, transport and compositor timestamps share System.nanoTime's clock. */
internal class DirectDisplayFrameTrace private constructor(
    private val generation: Long,
    val wireId: Long,
    private val file: File,
) {
    private data class Event(val stage: String, val frame: Long, val time: Long, val value: Long)

    private val lock = Object()
    private var pending = ArrayList<Event>()
    private var dropped = 0L
    private var closed = false
    private var touchOrdinal = 0L

    /** Single-finger gesture starts, numbered independently of video frames in each trace. */
    fun recordTouchDown(eventNs: Long, callbackNs: Long, submitReturnedNs: Long) {
        synchronized(lock) {
            val ordinal = ++touchOrdinal
            record("touch_down", ordinal, callbackNs, eventNs)
            record("touch_submit_return", ordinal, time = submitReturnedNs)
        }
    }

    fun record(stage: String, frame: Long, value: Long = 0, time: Long = System.nanoTime()) {
        synchronized(lock) {
            if (closed) return
            if (pending.size < 4096) pending.add(Event(stage, frame, time, value)) else dropped++
        }
    }

    fun close() {
        active.remove(generation, this)
        synchronized(lock) {
            closed = true
            lock.notifyAll()
        }
    }

    private fun writeBatches() {
        try {
            file.bufferedWriter().use { writer ->
                writer.write("stage\tframe_id\tmono_ns\tvalue\n")
                var spare = ArrayList<Event>()
                var rows = 0
                while (true) {
                    val batch: ArrayList<Event>
                    val lost: Long
                    val last: Boolean
                    synchronized(lock) {
                        if (!closed) lock.wait(250)
                        batch = pending
                        pending = spare
                        lost = dropped
                        dropped = 0
                        last = closed
                    }
                    for (event in batch) {
                        writer.write("${event.stage}\t${event.frame}\t${event.time}\t${event.value}\n")
                    }
                    if (lost != 0L) writer.write("dropped_trace\t0\t${System.nanoTime()}\t$lost\n")
                    rows += batch.size
                    if (rows >= 1_000_000) {
                        writer.write("trace_limit\t0\t${System.nanoTime()}\t$rows\n")
                        break
                    }
                    writer.flush()
                    if (last) break
                    batch.clear()
                    spare = batch
                }
            }
        } catch (e: IOException) {
            Log.w("ArtemisFrameTrace", "Frame trace output failed", e)
        } finally {
            close()
        }
    }

    companion object {
        private val active = ConcurrentHashMap<Long, DirectDisplayFrameTrace>()

        fun forSession(generation: Long, wireId: Long): DirectDisplayFrameTrace? =
            if (BuildConfig.DEBUG && active.isNotEmpty()) active[generation]?.takeIf { it.wireId == wireId } else null

        fun open(directory: File, generation: Long, wireId: Long): DirectDisplayFrameTrace? {
            if (!BuildConfig.DEBUG || !File(directory, "frame-trace.enable").isFile) return null
            val trace = DirectDisplayFrameTrace(generation, wireId, File(directory, "frame-trace-$wireId.tsv"))
            active.put(generation, trace)?.close()
            Thread(trace::writeBatches, "Artemis-FrameTrace").apply { isDaemon = true }.start()
            return trace
        }
    }
}
