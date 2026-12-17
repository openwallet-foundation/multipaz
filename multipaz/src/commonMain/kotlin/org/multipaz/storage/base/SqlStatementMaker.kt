package org.multipaz.storage.base

import org.multipaz.storage.StorageTableSpec

/**
 * Generates SQL statements and `WHERE` condition fragments for operations on a SQL table described
 * by [spec].
 *
 * When a non-null `collationCharset` is provided, text columns (`id` and `partitionId`) are created
 * with `COLLATE latin1_bin`.
 */
class SqlStatementMaker(
    /** Specification of the table for which SQL statements are generated. */
    val spec: StorageTableSpec,
    /** SQL column type used for text columns (`id` and, when partitioned, `partitionId`). */
    val textType: String,
    /** SQL column type used for the binary payload column (`data`). */
    val blobType: String,
    /** SQL column type used for the 64-bit expiration timestamp column (`expiration`). */
    val longType: String,
    /** Whether `UPDATE` and `DELETE` statements append a `RETURNING 1` clause. */
    val useReturningClause: Boolean,
    collationCharset: String?
) {
    /** SQL table name derived by prefixing [StorageTableSpec.name] with `"Mz"`. */
    val tableName = "Mz${spec.name}"

    private val collation = if (collationCharset != null) "COLLATE latin1_bin" else ""

    private val returning get() = if (useReturningClause) {
        "RETURNING 1"
    } else {
        ""
    }

    private val expirationCondition get() = if (spec.supportExpiration) {
        " AND expiration >= ?"
    } else {
        ""
    }

    private val partitionCondition get() = if (spec.supportPartitions) {
        " AND partitionId = ?"
    } else {
        ""
    }

    private val partitionDef = if (spec.supportPartitions) {
        "partitionId $textType $collation,"
    } else {
        ""
    }

    private val expirationDef = if (spec.supportExpiration) {
        "expiration $longType NOT NULL,"
    } else {
        ""
    }

    private val primaryKeyDef = if (spec.supportPartitions) {
        "PRIMARY KEY(partitionId, id)"
    } else {
        "PRIMARY KEY(id)"
    }

    /** SQL `CREATE TABLE IF NOT EXISTS` statement for creating the table. */
    val createTableStatement =
        """
            CREATE TABLE IF NOT EXISTS $tableName (
                $partitionDef
                id $textType $collation,
                $expirationDef
                data $blobType,
                $primaryKeyDef
            )
        """.trimIndent()

    /**
     * SQL `SELECT` statement to fetch `data` for a non-expired record by `id` (and `partitionId`
     * if partitioned).
     */
    val getStatement get() =
        """
            SELECT data
            FROM $tableName
            WHERE (id = ? $partitionCondition $expirationCondition)
        """.trimIndent()

    /**
     * SQL condition for the record with an id, a partition (if needed) and with
     * expiration check (if needed) already injected.
     *
     * This is needed for older Android Sqlite APIs that have no way to inject non-string
     * parameters.
     *
     * @param nowSeconds current epoch time in seconds used for expiration filtering.
     * @return SQL `WHERE` condition matching a record ID, optional partition, and optional expiration.
     */
    fun conditionWithExpiration(nowSeconds: Long): String {
        val expirationCheck = if (spec.supportExpiration) {
            expirationCondition.replace("?", nowSeconds.toString())
        } else {
            ""
        }
        return "id = ? $partitionCondition $expirationCheck"
    }

    /**
     * SQL `DELETE` statement to remove a specific record by `id` (and `partitionId` if
     * partitioned) when expired.
     */
    val purgeExpiredWithIdStatement =
        """
            DELETE
            FROM $tableName
            WHERE (id = ? $partitionCondition AND expiration < ?)
        """

    /**
     * SQL condition for the expired record with an id, and a partition (if needed).
     *
     * This is needed for older Android Sqlite APIs that have no way to inject non-string
     * parameters.
     *
     * @param timeSeconds cutoff epoch time in seconds; records with expiration less than this are matched.
     * @return SQL `WHERE` condition matching an expired record ID and optional partition.
     */
    fun purgeExpiredWithIdCondition(timeSeconds: Long): String {
        return "id = ? $partitionCondition AND expiration < $timeSeconds"
    }

    /** SQL `INSERT` statement to insert a new record into the table. */
    val insertStatement: String = run {
        val names = StringBuilder()
        val values = StringBuilder()
        if (spec.supportPartitions) {
            names.append("partitionId, ")
            values.append("?, ")
        }
        names.append("id")
        values.append("?")
        if (spec.supportExpiration) {
            names.append(", expiration")
            values.append(", ?")
        }
        names.append(", data")
        values.append(", ?")
        "INSERT INTO $tableName ($names) VALUES($values)"
    }

    /** SQL `UPDATE` statement to update `data` for an existing non-expired record. */
    val updateStatement =
        """
            UPDATE $tableName SET data = ?
            WHERE (id = ? $partitionCondition $expirationCondition)
            $returning
        """.trimIndent()

    /**
     * SQL `UPDATE` statement to update both `data` and `expiration` for an existing non-expired
     * record.
     */
    val updateWithExpirationStatement =
        """
            UPDATE $tableName SET data = ?, expiration = ?
            WHERE (id = ? $partitionCondition $expirationCondition)
            $returning
        """.trimIndent()

    /**
     * Builds a SQL `SELECT` statement to enumerate records in lexicographic order by `id`.
     *
     * @param withData `true` to select both `id` and `data`, or `false` to select only `id`.
     * @return SQL `SELECT` query string ordered by `id`.
     */
    fun enumerateStatement(withData: Boolean) =
        """
            SELECT ${if (withData) "id, data" else "id"}
            FROM $tableName
            WHERE (id > ? $partitionCondition $expirationCondition)
            ORDER BY id
        """.trimIndent()

    /**
     * Builds a SQL `SELECT` statement with a `LIMIT` clause to enumerate records in lexicographic
     * order by `id`.
     *
     * @param withData `true` to select both `id` and `data`, or `false` to select only `id`.
     * @return SQL `SELECT` query string ordered by `id` with a `LIMIT ?` placeholder.
     */
    fun enumerateWithLimitStatement(withData: Boolean) =
        """
            SELECT ${if (withData) "id, data" else "id"}
            FROM $tableName
            WHERE (id > ? $partitionCondition $expirationCondition)
            ORDER BY id
            LIMIT ?
        """.trimIndent()

    /**
     * SQL condition for the record with an id, a partition (if needed) and with
     * expiration check (if needed) already injected.
     *
     * This is needed for older Android Sqlite APIs that have no way to inject non-string
     * parameters.
     *
     * @param nowSeconds current epoch time in seconds used for expiration filtering.
     * @return SQL `WHERE` condition matching records with ID greater than a cursor, optional partition,
     *   and optional expiration.
     */
    fun enumerateConditionWithExpiration(nowSeconds: Long): String {
        val expirationCheck = if (spec.supportExpiration) {
            expirationCondition.replace("?", nowSeconds.toString())
        } else {
            ""
        }
        return "id > ? $partitionCondition $expirationCheck"
    }

    /**
     * SQL `SELECT 1` statement to check whether a non-expired record exists before updating or
     * deleting.
     */
    val deleteOrUpdateCheckStatement =
        """
            SELECT 1 FROM $tableName
            WHERE (id = ? $partitionCondition $expirationCondition)
        """.trimIndent()

    /**
     * SQL `DELETE` statement to delete a non-expired record by `id` (and `partitionId` if
     * partitioned).
     */
    val deleteStatement =
        """
            DELETE FROM $tableName
            WHERE (id = ? $partitionCondition $expirationCondition)
            $returning
        """.trimIndent()

    /** SQL `DELETE` statement to remove all rows from the table. */
    val deleteAllStatement =
        """
            DELETE FROM $tableName
        """.trimIndent()

    /** SQL `DELETE` statement to remove all rows belonging to a specific `partitionId`. */
    val deleteAllInPartitionStatement =
        """
            DELETE FROM $tableName
            WHERE (partitionId = ?)
        """.trimIndent()

    /** SQL `DELETE` statement to remove all rows whose `expiration` is before the given time. */
    val purgeExpiredStatement =
        """
            DELETE
            FROM $tableName
            WHERE (expiration < ?)
        """.trimIndent()
}