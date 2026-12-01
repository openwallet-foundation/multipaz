package org.multipaz.util

private const val MAX_GENERATED_PATH_DEPTH = 32
private const val MAX_GENERATED_PATHS = 1024

/**
 * Given a list (X0, X1, X2, ..., Xn, ...) generates a number of lists of the same length
 * where each list element in the `n`th position can assume values `0` up to `Xn`
 *
 * @return a list with all combinations as described above.
 * @throws IllegalArgumentException if any bound is negative or the depth or total number of
 *   combinations exceeds safe bounds ([MAX_GENERATED_PATH_DEPTH] / [MAX_GENERATED_PATHS]).
 */
@Throws(IllegalArgumentException::class)
fun List<Int>.generateAllPaths(): List<List<Int>> {
    if (isEmpty()) {
        return listOf(emptyList())
    }
    require(size <= MAX_GENERATED_PATH_DEPTH) {
        "Path depth $size exceeds maximum of $MAX_GENERATED_PATH_DEPTH"
    }
    require(all { it >= 0 }) {
        "Path bounds must be non-negative"
    }
    var totalPaths = 1L
    for (bound in this) {
        if (bound == 0) {
            return emptyList()
        }
        totalPaths *= bound.toLong()
        require(totalPaths <= MAX_GENERATED_PATHS) {
            "Combinatorial path count exceeds maximum of $MAX_GENERATED_PATHS"
        }
    }
    val allPaths = mutableListOf<List<Int>>()
    generate(0, MutableList(size) { 0 }, allPaths, this)
    return allPaths
}

private fun generate(
    index: Int,
    currentPath: MutableList<Int>,
    allPaths: MutableList<List<Int>>,
    maxPath: List<Int>
) {
    if (index == maxPath.size) {
        allPaths.add(currentPath.toList())
        return
    }
    for (value in 0 until maxPath[index]) {
        currentPath[index] = value
        generate(index + 1, currentPath, allPaths, maxPath)
    }
}
