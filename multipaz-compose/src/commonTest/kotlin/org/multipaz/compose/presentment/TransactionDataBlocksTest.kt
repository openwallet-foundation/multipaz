package org.multipaz.compose.presentment

import kotlinx.io.bytestring.ByteString
import org.multipaz.documenttype.TransactionType
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.prompt.TransactionDataRenderer
import org.multipaz.prompt.TransactionDataRendererRepository
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class TransactionDataBlocksTest {

    private object TypeA : TransactionType<String>(displayName = "A", identifier = "com.example.a")
    private object TypeB : TransactionType<String>(displayName = "B", identifier = "com.example.b")

    private fun item(type: TransactionType<String>, payload: String) = TransactionData(
        type = type,
        payload = payload,
        protocol = TransactionProtocol.OPENID4VP,
        rawBytes = ByteString(payload.encodeToByteArray()),
    )

    private val rendererA = TransactionDataRendererCompose(summary = { })

    private val repositoryA = TransactionDataRendererRepository().apply {
        addRenderer(TypeA.identifier, rendererA)
    }

    // The consent prompt refuses transaction data without a renderer before it is shown, so
    // reaching `transactionDataBlocks()` without one is a bug in the prompt: it fails loudly.
    @Test
    fun withoutRepositoryFailsWithTheType() {
        val e = assertFailsWith<IllegalStateException> {
            transactionDataBlocks(
                listOf(item(TypeA, "a1")),
                transactionDataRendererRepository = null
            )
        }
        assertTrue(e.message!!.contains(TypeA.identifier))
    }

    @Test
    fun typeWithoutRendererFailsWithTheType() {
        val e = assertFailsWith<IllegalStateException> {
            transactionDataBlocks(
                listOf(item(TypeB, "b1")),
                transactionDataRendererRepository = repositoryA
            )
        }
        assertTrue(e.message!!.contains(TypeB.identifier))
    }

    @Test
    fun rendererForAnotherToolkitFailsWithTheType() {
        val swiftUiLike = object : TransactionDataRenderer() {}
        val repository = TransactionDataRendererRepository().apply {
            addRenderer(TypeA.identifier, swiftUiLike)
        }
        assertFailsWith<IllegalStateException> {
            transactionDataBlocks(
                listOf(item(TypeA, "a1")),
                transactionDataRendererRepository = repository
            )
        }
    }

    @Test
    fun registeredTypeIsDrawnOnceWithAllItsItems() {
        val a1 = item(TypeA, "a1")
        val a2 = item(TypeA, "a2")

        val blocks = transactionDataBlocks(listOf(a1, a2), transactionDataRendererRepository = repositoryA)

        assertEquals(listOf(TransactionDataBlock.Wallet(TypeA.identifier, listOf(a1, a2), rendererA)), blocks)
    }

    @Test
    fun everyTypeIsDrawnAtThePlaceOfItsFirstItem() {
        val rendererB = TransactionDataRendererCompose(summary = { })
        val repository = TransactionDataRendererRepository().apply {
            addRenderer(TypeA.identifier, rendererA)
            addRenderer(TypeB.identifier, rendererB)
        }
        val b1 = item(TypeB, "b1")
        val a1 = item(TypeA, "a1")
        val b2 = item(TypeB, "b2")
        val a2 = item(TypeA, "a2")

        val blocks = transactionDataBlocks(
            listOf(b1, a1, b2, a2),
            transactionDataRendererRepository = repository
        )

        assertEquals(
            listOf(
                TransactionDataBlock.Wallet(TypeB.identifier, listOf(b1, b2), rendererB),
                TransactionDataBlock.Wallet(TypeA.identifier, listOf(a1, a2), rendererA),
            ),
            blocks
        )
    }

    @Test
    fun repositoryCanChooseRendererPerIdentifier() {
        val rendererB = TransactionDataRendererCompose(summary = { })
        val looked = mutableListOf<String>()
        val repository = object : TransactionDataRendererRepository() {
            override fun getRenderer(identifier: String): TransactionDataRenderer? {
                looked.add(identifier)
                return if (identifier == TypeB.identifier) rendererB else rendererA
            }
        }
        val a1 = item(TypeA, "a1")
        val b1 = item(TypeB, "b1")

        val blocks = transactionDataBlocks(
            listOf(a1, b1),
            transactionDataRendererRepository = repository
        )

        assertEquals(
            listOf(
                TransactionDataBlock.Wallet(TypeA.identifier, listOf(a1), rendererA),
                TransactionDataBlock.Wallet(TypeB.identifier, listOf(b1), rendererB),
            ),
            blocks
        )
        assertEquals(listOf(TypeA.identifier, TypeB.identifier), looked)
    }
}
