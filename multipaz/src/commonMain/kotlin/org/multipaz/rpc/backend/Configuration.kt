package org.multipaz.rpc.backend

/**
 * Simple interface to access configuration parameters.
 */
interface Configuration {
    /**
     * Returns the configuration value for [key], or `null` if no value is configured.
     *
     * @param key configuration parameter name.
     * @return the configured string value, or `null` if not set.
     */
    fun getValue(key: String): String?
}