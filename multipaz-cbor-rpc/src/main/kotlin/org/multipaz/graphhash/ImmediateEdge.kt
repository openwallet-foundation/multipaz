package org.multipaz.graphhash

/**
 * Directed graph [Edge] holding a direct reference to its [target] node.
 */
class ImmediateEdge(
    name: String,
    edgeKind: EdgeKind,
    override val target: Node
): Edge(name, edgeKind)