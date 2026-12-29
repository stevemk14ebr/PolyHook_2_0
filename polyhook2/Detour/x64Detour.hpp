//
// Created by steve on 7/4/17.
//

#ifndef POLYHOOK_2_X64DETOUR_HPP
#define POLYHOOK_2_X64DETOUR_HPP

#include "polyhook2/PolyHookOs.hpp"
#include "polyhook2/Detour/ADetour.hpp"
#include "polyhook2/Enums.hpp"
#include "polyhook2/Instruction.hpp"
#include <asmjit/x86.h>
#include <vector>

namespace PLH {

using std::optional;

class x64Detour : public Detour {

public:
    enum detour_scheme_t : uint8_t {
        VALLOC2 = 1 << 0, // use virtualalloc2 to allocate in range. Only on win10 > 1803
        INPLACE = 1 << 1,    // use push-ret for fnCallback in-place storage.
        CODE_CAVE = 1 << 2, //searching for code-cave to keep fnCallback.
        INPLACE_SHORT = 1 << 3, // spoils rax register
        MSVC_HOTPATCH = 1 << 4, // 2-byte entry short jump + 5/6-byte jump in adjacent padding
        RECOMMENDED = VALLOC2 | INPLACE | CODE_CAVE | MSVC_HOTPATCH,
        // first try to allocate, then fallback to code cave if not supported.
        // will not fallback on failure of allocation
        ALL = RECOMMENDED | INPLACE_SHORT,
    };

    x64Detour(uint64_t fnAddress, uint64_t fnCallback, uint64_t* userTrampVar);

    ~x64Detour() override;

    bool hook() override;

    bool unHook() override;

    Mode getArchType() const override;

    static uint8_t getMinJmpSize();

    detour_scheme_t getDetourScheme() const;

    void setDetourScheme(detour_scheme_t scheme);

    static const char* printDetourScheme(detour_scheme_t scheme);

protected:
    struct TranslationAlloc {
        uint64_t address;
        size_t size;
    };

    detour_scheme_t m_detourScheme = detour_scheme_t::RECOMMENDED; // this is the most stable configuration.
    optional<uint64_t> m_valloc2_region;
    std::vector<TranslationAlloc> m_translationAllocations;
    detour_scheme_t m_chosen_scheme = detour_scheme_t::VALLOC2;

    void freeAllocations();

    bool hookDefault(const insts_t& insts);
    bool hookHotpatch(const insts_t& insts);

    bool makeTrampoline(insts_t& prologue, insts_t& outJmpTable);

    // assumes we are looking within a +-2GB window
    template<uint16_t SIZE>
    optional<uint64_t> findNearestCodeCave(uint64_t address);

    optional<uint64_t> generateTranslationRoutine(const Instruction& instruction, uint64_t resume_address);

	using builder_fn_t = std::function<void(asmjit::x86::Assembler&)>;
    std::optional<insts_t> make_inplace_trampoline(uint64_t base_address, const builder_fn_t& builder);

    bool allocate_jump_to_callback(const insts_t& originalInsts);

    bool fitHookInstsIntoPrologue(
		const insts_t& originalInsts,
		const insts_t& hookInsts,
		detour_scheme_t chosenScheme
	);
};

constexpr x64Detour::detour_scheme_t operator|(x64Detour::detour_scheme_t lhs, x64Detour::detour_scheme_t rhs) {
    return static_cast<x64Detour::detour_scheme_t>(static_cast<uint8_t>(lhs) | static_cast<uint8_t>(rhs));
}

}
#endif //POLYHOOK_2_X64DETOUR_HPP
