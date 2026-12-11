package org.multipaz.prompt

/**
 * A repository of [TransactionDataRenderer], indexed by transaction type.
 *
 * Renderers are keyed by [org.multipaz.documenttype.TransactionType.identifier], for example
 * `"org.multipaz.transaction.ping"` or `"urn:eudi:sca:payment:1"`. A transaction type with no
 * renderer is refused by the consent prompt: its data is never approved without being shown. For a type that requires the holder to
 * accept its contents (see [org.multipaz.documenttype.TransactionType.requiresUserAcceptance]),
 * register a renderer that collects the acceptance: presentment refuses the transaction when none
 * was collected, so an application without a renderer for such a type fails instead of silently
 * signing a statement the holder never saw.
 *
 * The repository is passed to the consent prompt with each request, see [promptModelRequestConsent].
 * An application wanting different renderers for a given issuer or relying party can pass a
 * different repository for that request, or override [getRenderer].
 *
 * With [org.multipaz.presentment.SimplePresentmentSource], pass it as `transactionDataRendererRepository`.
 * A wallet that shows consent with its own [ShowConsentPromptFn] passes it to the prompt there instead, for
 * example as the `transactionDataRendererRepository` argument of [promptModelRequestConsent].
 */
open class TransactionDataRendererRepository {
    private val renderers = mutableMapOf<String, TransactionDataRenderer>()

    /**
     * Associates a renderer with a transaction type, replacing any renderer added for it before.
     *
     * @param identifier the [org.multipaz.documenttype.TransactionType.identifier].
     * @param renderer the [TransactionDataRenderer] to use for that transaction type.
     */
    fun addRenderer(identifier: String, renderer: TransactionDataRenderer) {
        renderers[identifier] = renderer
    }

    /**
     * Gets the renderer for a transaction type.
     *
     * @param identifier the [org.multipaz.documenttype.TransactionType.identifier].
     * @return the [TransactionDataRenderer] for that type or `null`, which the consent prompt
     *   refuses the request for.
     */
    open fun getRenderer(identifier: String): TransactionDataRenderer? = renderers[identifier]
}
