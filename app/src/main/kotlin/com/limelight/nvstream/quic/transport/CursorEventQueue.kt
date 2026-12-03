package com.limelight.nvstream.quic.transport

import com.limelight.nvstream.quic.SequencedCursorUpdate
import java.util.concurrent.ArrayBlockingQueue

/** FIFO shared with the executor. Two extra position slots cover the current and successor wire. */
internal class CursorEventQueue(private val regularCapacity: Int) :
    ArrayBlockingQueue<Runnable>(regularCapacity + POSITION_SLOTS) {

    internal class Position(
        val wire: Long,
        val sequence: Int,
        val delivery: Runnable,
    ) : Runnable by delivery

    // ThreadPoolExecutor admits work through offer(). Serialize producers; the worker may still
    // take a previous position during replacement. Already-running deliveries stay in order.
    @Synchronized
    override fun offer(task: Runnable): Boolean {
        if (task !is Position) {
            if (size >= regularCapacity && count { it !is Position } >= regularCapacity) return false
            return super.offer(task)
        }

        var positionCount = 0
        for (queued in this) {
            if (queued !is Position) continue
            positionCount++
            if (queued.wire == task.wire) {
                if (task.sequence - queued.sequence <= 0) return true
                remove(queued)
                // Reinsert at the tail, after any intervening reliable events.
                return super.offer(task)
            }
        }
        // Only unreliable positions can be discarded. Their decoded records own no byte arrays.
        return positionCount >= POSITION_SLOTS || super.offer(task)
    }

    companion object {
        private const val POSITION_SLOTS = 2

        fun delivery(record: SequencedCursorUpdate, task: Runnable): Runnable =
            if (record.update.shape == null) Position(record.update.wireId, record.sequence, task) else task
    }
}
