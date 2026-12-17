package org.multipaz.util

/**
 * Flexible binary search implementation.
 *
 * Function [good] is defined for ints from `0` to `high-1`. Find i such that
 * `(i == 0 || !good(i-1)) && (i == h || good(i))`. In other words, good(i) is
 * the "first" good = true.
 *
 * @param high exclusive upper bound of the search range `0 until high`.
 * @param good monotonic predicate tested over `0 until high`.
 * @return the smallest index in `0 until high` for which [good] returns `true`, or [high] if
 *   [good] returns `false` for all indices.
 */
fun findFirstGood(high: Int, good: (n: Int) -> Boolean): Int {
    var l = 0
    var h = high;
    while (true) {
        if (l == h) {
            return l
        }
        val m = (l + h) shr 1
        if (good.invoke(m)) {
            h = m
        } else {
            l = m + 1
        }
    }
}