package org.multipaz.graphhash

import kotlinx.io.bytestring.ByteString

/**
 * Directed graph node that has edges pointing to other nodes.
 *
 * @property edges outgoing edges from this node, hashed in sorted name order.
 * @property extra optional node-level metadata bytes incorporated into this node's hash.
 */
class Composite(val edges: List<Edge>, val extra: ByteString? = null): Node()