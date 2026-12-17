package org.multipaz.rpc.backend

import kotlinx.io.bytestring.ByteString

/**
 * Simple resource-retrieval interface.
 */
interface Resources {
    /**
     * Loads a binary resource by [name], or returns `null` if the resource does not exist.
     *
     * @param name resource identifier or path.
     * @return raw resource contents as a [ByteString], or `null` if not found.
     */
    fun getRawResource(name: String): ByteString?

    /**
     * Loads a text resource by [name], or returns `null` if the resource does not exist.
     *
     * @param name resource identifier or path.
     * @return resource contents as a [String], or `null` if not found.
     */
    fun getStringResource(name: String): String?
}