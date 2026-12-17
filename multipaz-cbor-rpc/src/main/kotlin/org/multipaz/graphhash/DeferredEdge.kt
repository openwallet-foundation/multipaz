package org.multipaz.graphhash

/**
 * Directed graph [Edge] whose [target] node is resolved lazily via [targetProducer].
 *
 * Used to represent recursive or cyclic graph references without requiring forward allocation.
 *
 * @property targetProducer supplier invoked on first access to resolve [target].
 */
class DeferredEdge(
    name: String,
    edgeKind: EdgeKind,
    val targetProducer: () -> Node
): Edge(name, edgeKind) {
    override val target: Node by lazy { targetProducer() }
}