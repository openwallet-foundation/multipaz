/*
 * Copyright 2023 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.multipaz.documenttype

/**
 * Enumeration of the different types of Document Attributes
 *
 * Attributes in documents can have different types and this
 * enumeration contains a type-system generic enough to be
 * used across various document formats. This is useful for
 * wallet and reader user interfaces which wants to provide UI
 * for inputting or displaying documents attributes.
 */
sealed class DocumentAttributeType {
    /** Arbitrary binary data. */
    data object Blob : DocumentAttributeType()

    /** A text string. */
    data object String : DocumentAttributeType()

    /** A numeric value. */
    data object Number : DocumentAttributeType()

    /** A calendar date without time of day. */
    data object Date : DocumentAttributeType()

    /** A date and time value. */
    data object DateTime : DocumentAttributeType()

    /** Binary image data (for example, a portrait or signature). */
    data object Picture : DocumentAttributeType()

    /** A boolean (`true`/`false`) value. */
    data object Boolean : DocumentAttributeType()

    /** A structured or composite attribute value (for example, a nested map or array). */
    data object ComplexType : DocumentAttributeType()

    /**
     * A string value selected from a predefined list of options.
     *
     * @property options the allowed [StringOption] choices.
     */
    data class StringOptions(val options: List<StringOption>) : DocumentAttributeType()

    /**
     * An integer value selected from a predefined list of options.
     *
     * @property options the allowed [IntegerOption] choices.
     */
    data class IntegerOptions(val options: List<IntegerOption>) : DocumentAttributeType()
}