package org.multipaz.prompt

import kotlinx.io.bytestring.ByteString
import org.multipaz.documenttype.TransactionType
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class TransactionDataRendererRequirementTest {

    private object Plain : TransactionType<String>(
        displayName = "Plain",
        identifier = "com.example.plain",
    )

    private object Other : TransactionType<String>(
        displayName = "Other",
        identifier = "com.example.other",
    )

    private class ToolkitA : TransactionDataRenderer()
    private class ToolkitB : TransactionDataRenderer()

    private fun <T : Any> item(type: TransactionType<T>, payload: T) =
        TransactionData(type, payload, TransactionProtocol.OPENID4VP, ByteString())

    private val anyRenderer: (TransactionDataRenderer) -> Boolean = { true }

    private fun repositoryWith(identifier: String, renderer: TransactionDataRenderer) =
        TransactionDataRendererRepository().apply { addRenderer(identifier, renderer) }

    @Test
    fun aRequestWithoutTransactionDataNeedsNoRenderer() {
        assertNull(checkMissingTransactionDataRenderer(emptyList(), repository = null, isUsable = anyRenderer))
    }

    // The three ways a renderer can be missing, each of which used to fall back to the built-in
    // rendering and let the person approve without seeing the data.
    @Test
    fun noRendererRegisteredForTheType() {
        assertEquals(
            Plain.identifier,
            checkMissingTransactionDataRenderer(listOf(item(Plain, "p")), TransactionDataRendererRepository(), anyRenderer)
        )
        // One registered for another type does not count.
        assertEquals(
            Plain.identifier,
            checkMissingTransactionDataRenderer(
                listOf(item(Plain, "p")), repositoryWith(Other.identifier, ToolkitA()), anyRenderer
            )
        )
    }

    @Test
    fun noRepositoryWasPassedToThePrompt() {
        assertEquals(
            Plain.identifier,
            checkMissingTransactionDataRenderer(listOf(item(Plain, "p")), repository = null, isUsable = anyRenderer)
        )
    }

    @Test
    fun aRendererMadeForAnotherToolkitCountsAsNone() {
        val repository = repositoryWith(Plain.identifier, ToolkitB())
        val usableHere: (TransactionDataRenderer) -> Boolean = { it is ToolkitA }
        assertEquals(
            Plain.identifier,
            checkMissingTransactionDataRenderer(listOf(item(Plain, "p")), repository, usableHere)
        )
        // The same renderer is fine for the toolkit it was made for.
        assertNull(checkMissingTransactionDataRenderer(listOf(item(Plain, "p")), repository) { it is ToolkitB })
    }

    @Test
    fun aRendererForEachTypeLetsThePromptThrough() {
        val repository = TransactionDataRendererRepository().apply {
            addRenderer(Plain.identifier, ToolkitA())
            addRenderer(Other.identifier, ToolkitA())
        }
        assertNull(
            checkMissingTransactionDataRenderer(listOf(item(Plain, "p"), item(Other, "o")), repository, anyRenderer)
        )
    }

    // The first type, in request order, without one is the one named.
    @Test
    fun theFirstTypeWithoutOneIsNamed() {
        val repository = repositoryWith(Plain.identifier, ToolkitA())
        assertEquals(
            Other.identifier,
            checkMissingTransactionDataRenderer(listOf(item(Plain, "p"), item(Other, "o")), repository, anyRenderer)
        )
    }
}
