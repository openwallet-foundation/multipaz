package org.multipaz.revocation

/**
 * Result of prefetching status and identifier lists from a revocation list aggregation endpoint.
 *
 * @property aggregationUri the aggregation endpoint URI that was queried (or empty if extraction
 *   from a certificate failed).
 * @property listUris list URIs advertised in the aggregation response's `status_lists` array.
 * @property fetchedUris list URIs that were fetched (or confirmed fresh in cache) and validated.
 * @property failedUris map of list URI to the error explaining why fetching or validation failed.
 * @property error top-level error if discovering, fetching, or parsing the aggregation manifest
 *   itself failed.
 */
data class RevocationAggregationResult(
    val aggregationUri: String,
    val listUris: List<String> = emptyList(),
    val fetchedUris: List<String> = emptyList(),
    val failedUris: Map<String, Throwable> = emptyMap(),
    val error: Throwable? = null,
)
