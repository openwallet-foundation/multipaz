package org.multipaz.mdoc.zkp.longfellow

import kotlinx.io.bytestring.ByteString

/** Statements for the zk proof. */
internal data class NativeAttribute(
    val key: String,
    val namespace: String,
    val value: ByteString
)