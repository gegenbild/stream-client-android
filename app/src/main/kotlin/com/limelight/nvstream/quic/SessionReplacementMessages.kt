package com.limelight.nvstream.quic

import java.security.MessageDigest

/**
 * Immutable request to prepare a dormant successor for one active Stream Session.
 *
 * <p>The predecessor identity is retained privately. The successor is a complete immutable
 * [StartSessionRequest], so initial negotiation and replacement negotiation share one schema.
 *
 * @property predecessorSessionWireId Exact nonzero active predecessor wire identifier.
 * @property successor Explicit successor Display and Video request.
 * @constructor Validate and defensively retain one replacement preparation request.
 * @param predecessorSessionId Exact nonzero active predecessor UUID.
 */
class PrepareSessionReplacementRequest(
    predecessorSessionId: ByteArray,
    val predecessorSessionWireId: Long,
    val successor: StartSessionRequest,
) {
    private val retainedPredecessorSessionId = predecessorSessionId.clone()

    init {
        requireSessionIdentifier(retainedPredecessorSessionId, "predecessorSessionId")
        require(predecessorSessionWireId in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
            "predecessorSessionWireId must be nonzero"
        }
    }

    /**
     * Copy the opaque predecessor Stream Session UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copyPredecessorSessionId(): ByteArray = retainedPredecessorSessionId.clone()

    /**
     * Test whether this request names the exact active predecessor proposal.
     *
     * @param predecessor Current active Host proposal.
     * @return Whether both predecessor identifiers match.
     */
    internal fun matchesPredecessor(predecessor: StartSessionResponse): Boolean {
        val predecessorId = predecessor.copySessionId()
        return try {
            MessageDigest.isEqual(retainedPredecessorSessionId, predecessorId) &&
                predecessorSessionWireId == predecessor.sessionWireId
        } finally {
            predecessorId.fill(0)
        }
    }

    override fun toString(): String =
        "PrepareSessionReplacementRequest(" +
            "predecessorSessionWireId=$predecessorSessionWireId, successor=$successor)"
}

/**
 * Immutable successful preparation response containing one dormant successor proposal.
 *
 * <p>Both opaque UUIDs remain private and are never rendered by [toString].
 *
 * @property correlationId Echoed positive post-admission Client request correlation.
 * @property successor Fresh dormant successor proposal.
 * @property commitLifetimeMillis Host-provided bounded relative commit lifetime.
 * @constructor Validate and defensively retain one successful preparation response.
 * @param replacementId Exact nonzero connection-scoped replacement UUID.
 */
class PrepareSessionReplacementResponse(
    val correlationId: Long,
    replacementId: ByteArray,
    val successor: StartSessionResponse,
    val commitLifetimeMillis: Long,
) {
    private val retainedReplacementId = replacementId.clone()

    init {
        require(correlationId >= StartSessionResponse.FIRST_POST_READY_CORRELATION_ID) {
            "correlationId must be greater than reserved IDs 1 and 2"
        }
        requireSessionIdentifier(retainedReplacementId, "replacementId")
        require(commitLifetimeMillis in MINIMUM_COMMIT_LIFETIME_MILLIS..MAXIMUM_COMMIT_LIFETIME_MILLIS) {
            "commitLifetimeMillis is outside the protocol range"
        }
    }

    /**
     * Copy the opaque connection-scoped replacement UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copyReplacementId(): ByteArray = retainedReplacementId.clone()

    override fun toString(): String =
        "PrepareSessionReplacementResponse(" +
            "successor=$successor, commitLifetimeMillis=$commitLifetimeMillis)"

    companion object {
        /** Smallest successful replacement commit lifetime. */
        const val MINIMUM_COMMIT_LIFETIME_MILLIS = 5_000L

        /** Largest successful replacement commit lifetime. */
        const val MAXIMUM_COMMIT_LIFETIME_MILLIS = 30_000L
    }
}

/**
 * Immutable request to commit one prepared successor at the Host replacement boundary.
 *
 * <p>The successor readiness record supplies the exact Client-selected receive limits installed
 * before this request is sent.
 *
 * @property successor Exact prepared successor readiness selection.
 * @constructor Validate and defensively retain one replacement commit request.
 * @param replacementId Exact prepared replacement UUID.
 * @param predecessorSessionId Exact active predecessor UUID.
 */
class CommitSessionReplacementRequest(
    replacementId: ByteArray,
    predecessorSessionId: ByteArray,
    val successor: SessionReadyRequest,
) {
    private val retainedReplacementId = replacementId.clone()
    private val retainedPredecessorSessionId = predecessorSessionId.clone()

    init {
        requireSessionIdentifier(retainedReplacementId, "replacementId")
        requireSessionIdentifier(retainedPredecessorSessionId, "predecessorSessionId")
    }

    /**
     * Copy the opaque connection-scoped replacement UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copyReplacementId(): ByteArray = retainedReplacementId.clone()

    /**
     * Copy the opaque predecessor Stream Session UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copyPredecessorSessionId(): ByteArray = retainedPredecessorSessionId.clone()

    /**
     * Validate all identities and successor limits against one prepared transaction.
     *
     * @param predecessor Exact active predecessor proposal.
     * @param preparation Exact successful preparation response.
     * @return Whether this request can commit that transaction.
     */
    internal fun matches(
        predecessor: StartSessionResponse,
        preparation: PrepareSessionReplacementResponse,
    ): Boolean {
        val predecessorId = predecessor.copySessionId()
        val preparedReplacementId = preparation.copyReplacementId()
        return try {
            MessageDigest.isEqual(retainedPredecessorSessionId, predecessorId) &&
                MessageDigest.isEqual(retainedReplacementId, preparedReplacementId) &&
                successor.matches(preparation.successor)
        } finally {
            predecessorId.fill(0)
            preparedReplacementId.fill(0)
        }
    }

    override fun toString(): String = "CommitSessionReplacementRequest(successor=$successor)"
}

/**
 * Immutable request to destroy one prepared successor without affecting its predecessor.
 *
 * @constructor Validate and defensively retain every transaction identity.
 * @param replacementId Exact prepared replacement UUID.
 * @param predecessorSessionId Exact active predecessor UUID.
 * @param successorSessionId Exact dormant successor UUID.
 */
class CancelSessionReplacementRequest(
    replacementId: ByteArray,
    predecessorSessionId: ByteArray,
    successorSessionId: ByteArray,
) {
    private val retainedReplacementId = replacementId.clone()
    private val retainedPredecessorSessionId = predecessorSessionId.clone()
    private val retainedSuccessorSessionId = successorSessionId.clone()

    init {
        requireSessionIdentifier(retainedReplacementId, "replacementId")
        requireSessionIdentifier(retainedPredecessorSessionId, "predecessorSessionId")
        requireSessionIdentifier(retainedSuccessorSessionId, "successorSessionId")
    }

    /**
     * Copy the opaque connection-scoped replacement UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copyReplacementId(): ByteArray = retainedReplacementId.clone()

    /**
     * Copy the opaque predecessor Stream Session UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copyPredecessorSessionId(): ByteArray = retainedPredecessorSessionId.clone()

    /**
     * Copy the opaque dormant successor Stream Session UUID.
     *
     * @return Independently owned exact 16-byte identifier.
     */
    fun copySuccessorSessionId(): ByteArray = retainedSuccessorSessionId.clone()

    /**
     * Validate every identifier against one prepared transaction.
     *
     * @param predecessor Exact active predecessor proposal.
     * @param preparation Exact successful preparation response.
     * @return Whether cancellation targets only that transaction.
     */
    internal fun matches(
        predecessor: StartSessionResponse,
        preparation: PrepareSessionReplacementResponse,
    ): Boolean {
        val predecessorId = predecessor.copySessionId()
        val replacementId = preparation.copyReplacementId()
        val successorId = preparation.successor.copySessionId()
        return try {
            MessageDigest.isEqual(retainedPredecessorSessionId, predecessorId) &&
                MessageDigest.isEqual(retainedReplacementId, replacementId) &&
                MessageDigest.isEqual(retainedSuccessorSessionId, successorId)
        } finally {
            predecessorId.fill(0)
            replacementId.fill(0)
            successorId.fill(0)
        }
    }

    override fun toString(): String = "CancelSessionReplacementRequest()"
}

/**
 * Require one nonzero protocol-v1 UUID-shaped session or replacement identifier.
 *
 * @param identifier Candidate exact identifier.
 * @param fieldName Stable field name for validation failures.
 */
private fun requireSessionIdentifier(
    identifier: ByteArray,
    fieldName: String,
) {
    require(
        identifier.size == StartSessionResponse.SESSION_ID_BYTES &&
            identifier.any { it != 0.toByte() },
    ) {
        "$fieldName must be a nonzero ${StartSessionResponse.SESSION_ID_BYTES}-byte value"
    }
}
