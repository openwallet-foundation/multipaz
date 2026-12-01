
#include "paths.h"

namespace {
constexpr size_t kMaxPathDepth = 32;
constexpr size_t kMaxGeneratedPaths = 1024;
}

static bool generate(
        int index,
        std::vector<int>& currentPath,
        std::vector<std::vector<int>>& allPaths,
        const std::vector<int>& maxPath) {
    if (allPaths.size() >= kMaxGeneratedPaths) {
        return false;
    }
    if (index == static_cast<int>(maxPath.size())) {
        allPaths.push_back(currentPath); // Add a copy of the completed path.
        return true;
    }
    for (int value = 0; value < maxPath[index]; ++value) {
        currentPath[index] = value;
        if (!generate(index + 1, currentPath, allPaths, maxPath)) {
            return false;
        }
    }
    return true;
}

std::vector<std::vector<int>> generateAllPaths(const std::vector<int>& maxPath) {
    if (maxPath.empty()) {
        return {{}};
    }
    if (maxPath.size() > kMaxPathDepth) {
        return {};
    }

    std::vector<std::vector<int>> allPaths;
    std::vector<int> currentPath(maxPath.size(), 0);
    if (!generate(0, currentPath, allPaths, maxPath)) {
        // Combinatorial limit exceeded; fail closed with no paths rather than
        // returning a truncated subset or exhausting WASM memory.
        return {};
    }
    return allPaths;
}
