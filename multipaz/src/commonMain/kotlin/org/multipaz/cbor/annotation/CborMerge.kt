package org.multipaz.cbor.annotation

/**
 * Marks a `Map` property in a [CborSerializable] class so its entries are merged directly into
 * the enclosing CBOR map during serialization and deserialization.
 *
 * At most one property in a class may be annotated with [CborMerge], and it must have type [Map].
 * During serialization, entries from the annotated map are written as top-level entries of the
 * object's CBOR map rather than under a nested key for the property. During deserialization,
 * entries whose text keys do not match declared fields (or the sealed type key) are placed into
 * this map.
 */
@Target(AnnotationTarget.FIELD)
@Retention(AnnotationRetention.SOURCE)
annotation class CborMerge()
