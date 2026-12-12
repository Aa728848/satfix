#pragma once
#include <cstdint>

namespace satfix::display {
// Legacy magnitude heuristic, measured in raw units (scale 100000).
// A negative sign alone is NOT evidence of fixed-point overflow.
constexpr int64_t magnitude_limit=INT64_MAX/100000;
constexpr bool extreme(int64_t raw) noexcept {
    return raw < -magnitude_limit || raw > magnitude_limit;
}
}
