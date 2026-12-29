//
// Created by steve on 7/4/17.
//
#pragma once

#include "polyhook2/PolyHookOs.hpp"
#include "polyhook2/Detour/ADetour.hpp"
#include "polyhook2/Enums.hpp"
#include "polyhook2/Instruction.hpp"

using namespace std::placeholders;

namespace PLH {

class x86Detour : public Detour {
public:
    enum detour_scheme_t : uint8_t {
        INLINE = 1 << 0,   // standard 5-byte relative jmp at function entry
        MSVC_HOTPATCH = 1 << 1, // 2-byte entry short jump + 5-byte jump in adjacent padding
        RECOMMENDED = INLINE | MSVC_HOTPATCH,
        ALL = RECOMMENDED,
    };

    x86Detour(uint64_t fnAddress, uint64_t fnCallback, uint64_t* userTrampVar);

    virtual ~x86Detour() = default;

    virtual bool hook() override;

    Mode getArchType() const override;

    detour_scheme_t getDetourScheme() const;

    void setDetourScheme(detour_scheme_t scheme);

    static const char* printDetourScheme(detour_scheme_t scheme);

protected:
    detour_scheme_t m_detourScheme = detour_scheme_t::RECOMMENDED;

    bool hookDefault(const insts_t& insts);
    bool hookHotpatch(const insts_t& insts);

    bool fixSpecialCases(insts_t& prologue);
    bool fixCallRoutineReturningSP(Instruction& callInst, const insts_t& routine);
    bool fixCallInlineReturningSP(Instruction& callInst);

    bool makeTrampoline(insts_t& prologue, insts_t& trampolineOut);
};

constexpr x86Detour::detour_scheme_t operator|(x86Detour::detour_scheme_t lhs, x86Detour::detour_scheme_t rhs) {
    return static_cast<x86Detour::detour_scheme_t>(static_cast<uint8_t>(lhs) | static_cast<uint8_t>(rhs));
}

}
