package org.multipaz.device

import org.multipaz.cbor.DataItem

/**
 * General-purpose [Assertion] that contains arbitrary Cbor data.
 *
 * @property data the CBOR [DataItem] payload contained in this assertion.
 */
class AssertionGenericCbor(val data: DataItem): Assertion()