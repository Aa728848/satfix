#pragma once
#include <cstdint>

namespace satfix::modifiers {
// Collect membership for up to four generic + mapped modifier pairs.
// No arithmetic here: present values still use the native lookup and clamps.
struct Queries {
    int generic[4]{};
    int mapped[4]{};
    unsigned count=0;
    unsigned present=0;
    void observe(int id) noexcept {
        for (unsigned k=0;k<count;++k)
            if (generic[k]==id || mapped[k]==id) present|=1u<<k;
    }
    bool absent(int id) const noexcept {
        for (unsigned k=0;k<count;++k) if (generic[k]==id) return !(present&(1u<<k));
        return false;
    }
};
} // namespace satfix::modifiers
