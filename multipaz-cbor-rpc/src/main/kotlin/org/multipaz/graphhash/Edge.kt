package org.multipaz.graphhash

/**
 * An edge in the directed graph.
 *
 * @property name edge label used to sort outgoing edges deterministically when hashing.
 * @property edgeKind structural relationship kind encoded into the node hash.
 */
sealed class Edge(
    val name: String,
    val edgeKind: EdgeKind,
) {
    /** Destination [Node] referenced by this edge. */
    abstract val target: Node
}