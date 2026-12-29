//
// Created by steve on 7/5/17.
//
#include <algorithm>
#include <format>
#include <functional>
#include <iterator>
#include <limits>
#include <set>
#include <sstream>

#include <asmtk/asmtk.h>

#include "polyhook2/Detour/x64Detour.hpp"
#include "polyhook2/MemProtector.hpp"
#include "polyhook2/Misc.hpp"

#include "./InternalUtils.hpp"

namespace PLH {

using std::optional;
using std::string;

using namespace asmjit;

namespace {
bool isRel32Reachable(uint64_t from, uint64_t to, uint8_t insSize) {
    const uint64_t next = from + insSize;
    if (to >= next) {
        return (to - next) <= static_cast<uint64_t>(std::numeric_limits<int32_t>::max());
    }
    return (next - to) <= (static_cast<uint64_t>(std::numeric_limits<int32_t>::max()) + 1ULL);
}
}

x64Detour::x64Detour(const uint64_t fnAddress, const uint64_t fnCallback, uint64_t* userTrampVar) :
    Detour(fnAddress, fnCallback, userTrampVar, getArchType()) {}

void x64Detour::freeAllocations() {
    if (m_valloc2_region) {
        allocator().free(*m_valloc2_region, 8);
        m_valloc2_region = {};
    }

    for (const auto& alloc : m_translationAllocations) {
        allocator().free(alloc.address, alloc.size);
    }
    m_translationAllocations.clear();
}

x64Detour::~x64Detour() {
    if (m_hooked) {
        unHook();
    } else {
        freeAllocations();
    }
}

Mode x64Detour::getArchType() const {
    return Mode::x64;
}

uint8_t x64Detour::getMinJmpSize() {
    return 6;
}

x64Detour::detour_scheme_t x64Detour::getDetourScheme() const {
    return m_detourScheme;
}

void x64Detour::setDetourScheme(detour_scheme_t scheme) {
    m_detourScheme = scheme;
}

const char* x64Detour::printDetourScheme(detour_scheme_t scheme)
{
        switch (scheme) {
        case VALLOC2: return "VALLOC2";
        case INPLACE: return "INPLACE";
        case CODE_CAVE: return "CODE_CAVE";
        case INPLACE_SHORT: return "INPLACE_SHORT";
        case HOTPATCH: return "HOTPATCH";
        case RECOMMENDED: return "RECOMMENDED";
        case ALL: return "ALL";
        default: return "UNKNOWN";
        }
}

template<uint16_t SIZE>
optional<uint64_t> x64Detour::findNearestCodeCave(uint64_t address) {
    static_assert(SIZE + 1 < FINDPATTERN_SCRATCH_SIZE);
    static_assert(SIZE + 1 < FINDPATTERN_SCRATCH_SIZE);

    const uint64_t chunkSize = 64000;
    auto* data = new unsigned char[chunkSize];
    auto delete_data = finally([=]() {
        delete[] data;
    });

    // RPM so we don't pagefault, careful to check for partial reads

    // these patterns are listed in order of most accurate to least accurate with size taken into account
    // simple c3 ret is more accurate than c2 ?? ?? and series of CC or 90 is more accurate than complex multi-byte nop
    string CC_PATTERN_RET = "c3 " + repeat_n("cc", SIZE, " ");
    string NOP1_PATTERN_RET = "c3 " + repeat_n("90", SIZE, " ");

    string CC_PATTERN_RETN = "c2 ?? ?? " + repeat_n("cc", SIZE, " ");
    string NOP1_PATTERN_RETN = "c2 ?? ?? " + repeat_n("90", SIZE, " ");

    const char* NOP2_RET = "c3 0f 1f 44 00 00";
    const char* NOP3_RET = "c3 0f 1f 84 00 00 00 00 00";
    const char* NOP4_RET = "c3 66 0f 1f 84 00 00 00 00 00";
    const char* NOP5_RET = "c3 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP6_RET = "c3 cc cc cc cc cc cc 66 0f 1f 44 00 00";
    const char* NOP7_RET = "c3 66 66 66 66 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP8_RET = "c3 cc cc cc cc cc cc 66 0f 1f 84 00 00 00 00 00";
    const char* NOP9_RET = "c3 cc cc cc cc cc cc 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP10_RET = "c3 cc cc cc cc cc cc cc 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP11_RET = "c3 cc cc cc cc cc cc cc 66 66 0f 1f 84 00 00 00 00 00";

    const char* NOP2_RETN = "c2 ?? ?? 0f 1f 44 00 00";
    const char* NOP3_RETN = "c2 ?? ?? 0f 1f 84 00 00 00 00 00";
    const char* NOP4_RETN = "c2 ?? ?? 66 0f 1f 84 00 00 00 00 00";
    const char* NOP5_RETN = "c2 ?? ?? 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP6_RETN = "c2 ?? ?? cc cc cc cc cc cc 66 0f 1f 44 00 00";
    const char* NOP7_RETN = "c2 ?? ?? 66 66 66 66 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP8_RETN = "c2 ?? ?? cc cc cc cc cc cc 66 0f 1f 84 00 00 00 00 00";
    const char* NOP9_RETN = "c2 ?? ?? cc cc cc cc cc cc 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP10_RETN = "c2 ?? ?? cc cc cc cc cc cc cc 66 66 0f 1f 84 00 00 00 00 00";
    const char* NOP11_RETN = "c2 ?? ?? cc cc cc cc cc cc cc 66 66 0f 1f 84 00 00 00 00 00";

    // Scan in the same order as listing above
    const char* PATTERNS_OFF1[] = {
        CC_PATTERN_RET.c_str(), NOP1_PATTERN_RET.c_str(), NOP2_RET, NOP3_RET, NOP4_RET,
        NOP5_RET, NOP6_RET, NOP7_RET, NOP8_RET, NOP9_RET, NOP10_RET, NOP11_RET
    };

    const char* PATTERNS_OFF3[] = {
        CC_PATTERN_RETN.c_str(), NOP1_PATTERN_RETN.c_str(), NOP2_RETN, NOP3_RETN, NOP4_RETN,
        NOP5_RETN, NOP6_RETN, NOP7_RETN, NOP8_RETN, NOP9_RETN, NOP10_RETN, NOP11_RETN
    };

    // Most common:
    // https://gist.github.com/stevemk14ebr/d117e8d0fd1432fb2a92354a034ce5b9
    // We check for rets to verify it's not like a mid function or jmp table pad
    // [0xc3 | 0xC2 ? ? ? ? ] & 6666666666660f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & 0f1f440000
    // [0xc3 | 0xC2 ? ? ? ? ] & 0f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & cccccccccccc660f1f440000
    // [0xc3 | 0xC2 ? ? ? ? ] & cccccccccccc660f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & cccccccccccccc66660f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & cccccccccccccccccccccccccccc66660f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & cccccccccccc66660f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & 66660f1f840000000000
    // [0xc3 | 0xC2 ? ? ? ? ] & 660f1f840000000000

    // Search 2GB below
    for (uint64_t search = address - chunkSize; (search + chunkSize) >= calc_2gb_below(address); search -= chunkSize) {
        size_t read = 0;
        if (accessor().safe_mem_read(search, (uint64_t) data, chunkSize, read)) {
            assert(read <= chunkSize);
            if (read == 0 || read < SIZE)
                continue;

            auto finder = [&](const char* pattern, const uint64_t offset) -> optional<uint64_t> {
                if (auto found = (uint64_t) findPattern_rev((uint64_t) data, read, pattern)) {
                    return search + (found + offset - (uint64_t) data);
                }
                return {};
            };

            for (const char* pat: PATTERNS_OFF1) {
                if (getPatternSize(pat) - 1 < SIZE)
                    continue;

                if (auto found = finder(pat, 1)) {
                    return found;
                }
            }

            for (const char* pat: PATTERNS_OFF3) {
                if (getPatternSize(pat) - 3 < SIZE)
                    continue;

                if (auto found = finder(pat, 3)) {
                    return found;
                }
            }
        }
    }

    // Search 2GB above
    for (uint64_t search = address; (search + chunkSize) < calc_2gb_above(address); search += chunkSize) {
        size_t read = 0;
        if (accessor().safe_mem_read(search, (uint64_t) data, chunkSize, read)) {
//            uint32_t contiguousInt3 = 0;
//            uint32_t contiguousNop = 0;

            assert(read <= chunkSize);
            if (read == 0 || read < SIZE) {
                continue;
            }

            auto finder = [&](const char* pattern, const uint64_t offset) -> optional<uint64_t> {
                if (auto found = (uint64_t) findPattern((uint64_t) data, read, pattern)) {
                    return search + (found + offset - (uint64_t) data);
                }
                return {};
            };

            for (const char* pat: PATTERNS_OFF1) {
                if (getPatternSize(pat) - 1 < SIZE) {
                    continue;
                }

                if (auto found = finder(pat, 1)) {
                    return found;
                }
            }

            for (const char* pat: PATTERNS_OFF3) {
                if (getPatternSize(pat) - 3 < SIZE) {
                    continue;
                }

                if (auto found = finder(pat, 3)) {
                    return found;
                }
            }
        }
    }
    return {};
}

std::optional<insts_t> x64Detour::make_inplace_trampoline(const uint64_t base_address, const builder_fn_t& builder) {
    CodeHolder code;
    code.init(Environment{Arch::kX64}, base_address);
    x86::Assembler a(&code);

    builder(a);

    if (const auto error = code.flatten()) {
        const auto message = std::string("Failed to flatten in-place trampoline: ")
                             + asmjit::DebugUtils::errorAsString(error);
        PLH::Log::log(message, PLH::ErrorLevel::SEV);
        return {};
    }

    const size_t codeSize = code.codeSize();
    std::vector<uint8_t> buffer(codeSize);
    if (const auto error = code.copyFlattenedData(buffer.data(), codeSize)) {
        const auto message = std::string("Failed to copy in-place trampoline: ")
                             + asmjit::DebugUtils::errorAsString(error);
        PLH::Log::log(message, PLH::ErrorLevel::SEV);
        return {};
    }

    MemAccessor hostAccessor;
    const auto bufStart = reinterpret_cast<uint64_t>(buffer.data());
    return m_disasm.disassemble(bufStart, base_address, base_address + codeSize, hostAccessor);
}


bool x64Detour::fitHookInstsIntoPrologue(
	const insts_t& originalInsts,
	const insts_t& hookInsts,
	const detour_scheme_t chosenScheme
) {
	// min size of patches that may split instructions
	// For valloc & code cave, we insert the jump, hence we take only size of the 1st instruction.
	// For inplace, we calculate the size of the generated code.
	uint64_t minProlSz = (chosenScheme == VALLOC2 || chosenScheme == CODE_CAVE)
		? hookInsts.begin()->size()
		: hookInsts.rbegin()->getAddress() + hookInsts.rbegin()->size() - hookInsts.begin()->getAddress();

	uint64_t roundProlSz = minProlSz;  // nearest size to min that doesn't split any instructions

	// find the prologue section we will overwrite with jmp + zero or more nops
	const auto prologueOpt = calcNearestSz(originalInsts, minProlSz, roundProlSz);

	if (!prologueOpt) {
		Log::log("Function too small to hook safely!", ErrorLevel::WARN);
		return false;
	}

	assert(roundProlSz >= minProlSz);
	auto prologue = *prologueOpt;

	if (!expandProlSelfJmps(prologue, originalInsts, minProlSz, roundProlSz)) {
		Log::log("Function needs a prologue jmp table but it's too small to insert one", ErrorLevel::WARN);
		return false;
	}

	m_chosen_scheme = chosenScheme;
	m_originalInsts = prologue;
	m_hookInsts = hookInsts,
	m_hookSize = (uint32_t) roundProlSz;
	m_nopProlOffset = (uint16_t) minProlSz;

	Log::log("Prologue to overwrite:\n" + instsToStr(prologue, accessor()) + "\n", ErrorLevel::INFO);

	// copy all the prologue stuff to trampoline
	insts_t jmpTblOpt;
	if (!makeTrampoline(prologue, jmpTblOpt)) {
		m_originalInsts.clear();
		m_hookInsts.clear();
		return false;
	}

	Log::log("m_trampoline: " + int_to_hex(m_trampoline) + "\n", ErrorLevel::INFO);
	Log::log("m_trampolineSz: " + int_to_hex(m_trampolineSz) + "\n", ErrorLevel::INFO);

	auto tramp_instructions = m_disasm.disassemble(m_trampoline, m_trampoline, m_trampoline + m_trampolineSz, accessor());
	Log::log("Trampoline:\n" + instsToStr(tramp_instructions, accessor()) + "\n", ErrorLevel::INFO);
	if (!jmpTblOpt.empty()) {
		Log::log("Trampoline Jmp Tbl:\n" + instsToStr(jmpTblOpt, accessor()) + "\n", ErrorLevel::INFO);
	}

	return true;
}

bool x64Detour::allocate_jump_to_callback(const insts_t& originalInsts) {
    // Insert valloc description
    if (m_detourScheme & detour_scheme_t::VALLOC2 && allocator().supportsBoundedAllocation()) {
        Log::log(std::format("Trying scheme: {}", printDetourScheme(detour_scheme_t::VALLOC2)), ErrorLevel::INFO);

        auto max = AlignDownwards(calc_2gb_above(m_fnAddress), getPageSize());
        auto min = AlignDownwards(calc_2gb_below(m_fnAddress), getPageSize());

        // each block is m_blocksize (8) at the time of writing. Do not write more than this.
        auto region = allocator().allocate(8, 8, m_fnAddress, 0x7ff80000ULL);
        if (!region) {
            Log::log("VirtualAlloc2 failed to find a region near function", ErrorLevel::WARN);
        } else if (*region < min || *region >= max) {
            // Workaround for WINE bug, VirtualAlloc2 does not return region in the correct range (always?)
            // see: https://github.com/stevemk14ebr/PolyHook_2_0/pull/168
            allocator().free(*region, 8);
            region.reset();
            Log::log("VirtualAlloc2 failed allocate within requested range", ErrorLevel::WARN);
            // intentionally try other schemes.
        } else {
        	const auto hookInsts = makex64MinimumJump(m_fnAddress, m_fnCallback, *region);

        	if (fitHookInstsIntoPrologue(originalInsts, hookInsts, detour_scheme_t::VALLOC2)) {
        		MemoryProtector region_protector(*region, 8, ProtFlag::RWX, accessor(), false);
        		m_valloc2_region = *region;

        		return true;
        	}
            allocator().free(*region, 8);
        }
    }

    // The In-place scheme may only be done for functions with a large enough prologue,
    // otherwise this will overwrite adjacent bytes. The default in-place scheme is non-spoiling,
    // but larger, which reduces chances of success.
    if (m_detourScheme & detour_scheme_t::INPLACE) {
        Log::log(std::format("Trying scheme: {}", printDetourScheme(detour_scheme_t::INPLACE)), ErrorLevel::INFO);

         const auto hookInsts = make_inplace_trampoline(m_fnAddress, [&](auto& a) {
            a.lea(x86::rsp, x86::ptr(x86::rsp, -0x80));
            a.push(x86::rax);
            a.mov(x86::rax, m_fnCallback);
            a.xchg(x86::ptr(x86::rsp), x86::rax);
            a.ret(0x80);
        });

        if (hookInsts && fitHookInstsIntoPrologue(originalInsts, *hookInsts, detour_scheme_t::INPLACE)) {
			return true;
        }
    }

    // Code cave is our almost last recommended approach since it may potentially find a region of unstable memory.
    // We're really space constrained, try to do some stupid hacks like checking for 0xCC's near us
    if (m_detourScheme & detour_scheme_t::CODE_CAVE) {
        Log::log(std::format("Trying scheme: {}", printDetourScheme(detour_scheme_t::CODE_CAVE)), ErrorLevel::INFO);

		if (const auto cave = findNearestCodeCave<8>(m_fnAddress)) {
			Log::log(std::format("Found code cave at: {}", (void*) *cave), ErrorLevel::INFO);
			const auto hookInsts = makex64MinimumJump(m_fnAddress, m_fnCallback, *cave);
			if (fitHookInstsIntoPrologue(originalInsts, hookInsts, detour_scheme_t::CODE_CAVE)) {
				MemoryProtector cave_protector(*cave, 8, ProtFlag::RWX, accessor(), false);

				return true;
			}
        }

        Log::log("No code caves found near function", ErrorLevel::SEV);
    }

    // This short in-place scheme works almost like the default in-place scheme, except that it doesn't
    // try to not spoil shadow space. It doesn't mean that it will necessarily spoil it, though.
    if (m_detourScheme & detour_scheme_t::INPLACE_SHORT) {
        Log::log(std::format("Trying scheme: {}", printDetourScheme(detour_scheme_t::INPLACE_SHORT)), ErrorLevel::INFO);

        const auto hookInsts = make_inplace_trampoline(m_fnAddress, [&](auto& a) {
            a.mov(x86::rax, m_fnCallback);
            a.push(x86::rax);
            a.ret();
        });

        if (hookInsts && fitHookInstsIntoPrologue(originalInsts, *hookInsts, detour_scheme_t::INPLACE_SHORT)) {
        	return true;
        }
    }

    Log::log("None of the allowed hooking schemes have succeeded", ErrorLevel::SEV);

    if (!m_hookInsts.empty()) {
    	// Since we failed, we expect hook instructions to be empty
        Log::log("Invalid state: hook instructions are not empty", ErrorLevel::SEV);
    }

    return {};
}

bool x64Detour::hook() {
    Log::log("m_fnAddress: " + int_to_hex(m_fnAddress) + "\n", ErrorLevel::INFO);

    insts_t insts = m_disasm.disassemble(m_fnAddress, m_fnAddress, m_fnAddress + 100, accessor());
    Log::log("Original function:\n" + instsToStr(insts, accessor()) + "\n", ErrorLevel::INFO);

    if (insts.empty()) {
        Log::log("Disassembler unable to decode any valid instructions", ErrorLevel::SEV);
        return false;
    }

    if (!followJmp(insts)) {
        Log::log("Prologue jmp resolution failed", ErrorLevel::SEV);
        return false;
    }

    // update given fn address to resolved one
    m_fnAddress = insts.front().getAddress();

    const bool allowHotpatch = (m_detourScheme & detour_scheme_t::HOTPATCH) != 0;
    const bool allowDefault = (m_detourScheme & ~detour_scheme_t::HOTPATCH) != 0;

    if (allowHotpatch && (m_preferHotpatch || !allowDefault)) {
        if (hookHotpatch(insts)) {
            return true;
        }
        if (allowDefault) {
            Log::log("Hotpatch scheme not applicable, falling back to default detour schemes", ErrorLevel::INFO);
        }
    }

    if (allowDefault && hookDefault(insts)) {
        return true;
    }

    if (allowHotpatch && allowDefault && !m_preferHotpatch && hookHotpatch(insts)) {
        return true;
    }

    return false;
}

bool x64Detour::hookHotpatch(const insts_t& insts) {
    auto planOpt = planHotpatch(insts);
    if (!planOpt) {
        return false;
    }
    auto plan = std::move(*planOpt);

    const bool directReachable = isRel32Reachable(plan.slot5Address, m_fnCallback, 5);
    if (!directReachable && !allocator().supportsBoundedAllocation()) {
        Log::log("Hotpatch needs a near allocation for a distant callback, but allocator does not support bounded allocation", ErrorLevel::WARN);
        return false;
    }

    uint64_t auxAddr = 0;
    uint16_t auxSize = 0;
    bool committed = false;
    auto rollback = finally([&]() {
        if (!committed) {
            if (auxAddr) {
                allocator().free(auxAddr, auxSize);
            }
            releaseHotpatchResources();
            freeAllocations();
        }
    });

    Log::log("Hotpatch prologue:\n" + instsToStr(plan.prologue, accessor()) + "\n", ErrorLevel::INFO);

    insts_t jmpTblOpt;
    if (!makeTrampoline(plan.prologue, jmpTblOpt)) {
        return false;
    }

    auto tramp_instructions = m_disasm.disassemble(m_trampoline, m_trampoline, m_trampoline + m_trampolineSz, accessor());
    Log::log("Trampoline:\n" + instsToStr(tramp_instructions, accessor()) + "\n\n", ErrorLevel::INFO);
    if (!jmpTblOpt.empty()) {
        Log::log("Trampoline Jmp Tbl:\n" + instsToStr(jmpTblOpt, accessor()) + "\n\n", ErrorLevel::INFO);
    }

    uint64_t slotAddress = plan.slot5Address;
    insts_t slotHookInsts;

    if (directReachable) {
        slotHookInsts = makeRelJmp(plan.slot5Address, m_fnCallback, Mode::x64);
    } else {
        // Prefer the 6-byte /FUNCTIONPADMIN slot (`FF 25 rel32` + 8-byte holder) when available;
        // otherwise use the 5-byte slot (`E9 rel32` + 16-byte near stub).
        const bool useSlot6 = plan.slot6Address != 0;
        slotAddress = useSlot6 ? plan.slot6Address : plan.slot5Address;
        const uint8_t slotSize = useSlot6 ? 6 : 5;
        auxSize = useSlot6 ? 8 : 16;

        auto auxOpt = allocator().allocate(auxSize, 8, slotAddress, 0x7ff80000ULL);
        if (!auxOpt) {
            Log::log("Hotpatch failed to allocate near callback storage", ErrorLevel::SEV);
            return false;
        }
        auxAddr = *auxOpt;
        if (!isRel32Reachable(slotAddress, auxAddr, slotSize)) {
            Log::log("Hotpatch near callback allocation out of reach", ErrorLevel::SEV);
            return false;
        }

        // Keep RWX on shared allocator pages so adjacent trampolines/stubs stay executable.
        MemoryProtector auxProt(auxAddr, auxSize, ProtFlag::RWX, accessor(), false);
        if (!auxProt.isGood()) {
            return false;
        }

        if (useSlot6) {
            const auto minJump = makex64MinimumJump(slotAddress, m_fnCallback, auxAddr);
            ZydisDisassembler::writeEncoding(minJump[0], accessor()); // 8-byte dest holder
            slotHookInsts = { minJump[1] };                           // 6-byte FF 25 rel32
        } else {
            const auto stubInsts = makex64MinimumJump(auxAddr, m_fnCallback, auxAddr + 6);
            ZydisDisassembler::writeEncoding(stubInsts, accessor());
            slotHookInsts = makeRelJmp(slotAddress, auxAddr, Mode::x64);
        }
    }

    Log::log("Hotpatch slot: " + int_to_hex(slotAddress) + "\n", ErrorLevel::INFO);
    if (!applyHotpatch(slotAddress, slotHookInsts, auxAddr, auxSize)) {
        return false;
    }

    committed = true;
    m_chosen_scheme = detour_scheme_t::HOTPATCH;
    Log::log(std::format("Chosen detour scheme: {}", printDetourScheme(m_chosen_scheme)), ErrorLevel::INFO);
    return true;
}

bool x64Detour::hookDefault(const insts_t& insts) {
    if (!allocate_jump_to_callback(insts)) {
        return false;
    }

    Log::log(std::format("Chosen detour scheme: {}", printDetourScheme(m_chosen_scheme)) , ErrorLevel::INFO);

    *m_userTrampVar = m_trampoline;

    Log::log("Hook instructions: \n" + instsToStr(m_hookInsts, accessor()) + "\n", ErrorLevel::INFO);
	// We must not unset protections on destroy, since this will remove the Write permission
	// that might be used by other instructions allocated within the same memory mapping
    MemoryProtector prot(m_fnAddress, m_hookSize, ProtFlag::RWX, accessor(), false);
    ZydisDisassembler::writeEncoding(m_hookInsts, accessor());

    Log::log("Hook size: " + std::to_string(m_hookSize) + "\n", ErrorLevel::INFO);
    Log::log("Prologue offset: " + std::to_string(m_nopProlOffset) + "\n", ErrorLevel::INFO);

    // Nop the space between jmp and end of prologue
    assert(m_hookSize >= m_nopProlOffset);
    m_nopSize = (uint16_t) (m_hookSize - m_nopProlOffset);
    const auto nops = make_nops(m_fnAddress + m_nopProlOffset, m_nopSize);
    ZydisDisassembler::writeEncoding(nops, accessor());

    m_hooked = true;
    return true;
}

bool x64Detour::unHook() {
    bool status = Detour::unHook();
    freeAllocations();
    return status;
}

/**
 * Holds a list of instructions that require us to store contents of the scratch register
 * into the original destination address. For example, in `add [0x...], rbx` after translation
 * we also need to store it: `add rax, rbx` && `mov [r15], rax`, where as in cmp instruction for
 * instance there is no such requirement.
 */
const auto& get_instructions_to_store() {
	const static std::set<string> instructions_to_store = {
		"adc", "add", "and", "bsf", "bsr", "btc", "btr", "bts",
		"cmovb", "cmove", "cmovl", "cmovle", "cmovnb", "cmovnbe", "cmovnl", "cmovnle",
		"cmovno", "cmovnp", "cmovns", "cmovnz", "cmovo", "cmovp", "cmovs", "cmovz",
		"cmpxchg", "crc32", "cvtsi2sd", "cvtsi2ss", "dec", "extractps", "inc", "mov",
		"neg", "not", "or", "pextrb", "pextrd", "pextrq", "rcl", "rcr", "rol", "ror",
		"sal", "sar", "sbb", "setb", "setbe", "setl", "setle", "setnb", "setnbe", "setnl",
		"setnle", "setno", "setnp", "setns", "setnz", "seto", "setp", "sets", "setz", "shl",
		"shld", "shr", "shrd", "sub", "verr", "verw", "xadd", "xchg", "xor"
	};

	return instructions_to_store;
}

const auto& get_a_to_b() {
	const static std::map<ZydisRegister, ZydisRegister> a_to_b{
	    {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RBX},
		{ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_EBX},
		{ZYDIS_REGISTER_AX,  ZYDIS_REGISTER_BX},
		{ZYDIS_REGISTER_AH,  ZYDIS_REGISTER_BH},
		{ZYDIS_REGISTER_AL,  ZYDIS_REGISTER_BL},
	};

	return a_to_b;
}

const auto& get_class_to_reg() {
	const static std::map<ZydisRegisterClass, ZydisRegister> class_to_reg{
	    {ZYDIS_REGCLASS_GPR64, ZYDIS_REGISTER_RAX},
		{ZYDIS_REGCLASS_GPR32, ZYDIS_REGISTER_EAX},
		{ZYDIS_REGCLASS_GPR16, ZYDIS_REGISTER_AX},
		{ZYDIS_REGCLASS_GPR8,  ZYDIS_REGISTER_AL},
	};

	return class_to_reg;
}

/**
 * For push/pop operations, we have to use 64-bit operands.
 * This map translates all possible scratch registers into
 * the corresponding 64-bit register for push/pop operations.
 */
const auto& get_scratch_to_64() {
	const static std::map<string, string> scratch_to_64{
	    {"rbx", "rbx"},
		{"ebx", "rbx"},
		{"bx",  "rbx"},
		{"bh",  "rbx"},
		{"bl",  "rbx"},
		{"rax", "rax"},
		{"eax", "rax"},
		{"ax",  "rax"},
		{"ah",  "rax"},
		{"al",  "rax"},
	};

	return scratch_to_64;
}

struct TranslationResult {
    string instruction;
    string scratch_register;
    string address_register;
};

/**
 * Generates an equivalent instruction that replaces memory operand with register
 * of corresponding size.
 */
optional<TranslationResult> translate_instruction(const Instruction& instruction) {
    const auto& mnemonic = instruction.getMnemonic();
    ZydisRegister scratch_register;
    string scratch_register_string, address_register_string, second_operand_string;

    if (instruction.hasImmediate()) {// 2nd operand is immediate
        const auto inst_contains = [&](const string& needle) {
            return string_contains(instruction.getFullName(), needle);
        };

        // We need to pick a register that matches the pointer size.
        // Only the mov instruction can encode 64-bit immediate, so it is a special case
        scratch_register_string =
            inst_contains("qword") ? (instruction.getMnemonic() == "mov" ? "rax" : "eax") :
            inst_contains("dword") ? "eax" :
            inst_contains("word") ? "ax" :
            inst_contains("byte") ? "al" : "";

        if (scratch_register_string.empty()) {
            Log::log("Failed to detect pointer size: " + instruction.getFullName(), ErrorLevel::SEV);
            return {};
        }

        const auto imm_size = instruction.getImmediateSize();
        const auto immediate_string =
            imm_size == 8 ? int_to_hex((uint64_t) instruction.getImmediate()) :
            imm_size == 4 ? int_to_hex((uint32_t) instruction.getImmediate()) :
            imm_size == 2 ? int_to_hex((uint16_t) instruction.getImmediate()) :
            imm_size == 1 ? int_to_hex((uint8_t) instruction.getImmediate()) : "";

        if (immediate_string.empty()) {
            Log::log("Unexpected size of immediate: " + std::to_string(imm_size), ErrorLevel::SEV);
            return {};
        }

        address_register_string = "r15";
        second_operand_string = immediate_string;
    } else if (instruction.hasRegister()) {// 2nd operand is register
        const auto reg = instruction.getRegister();
        const auto regClass = ZydisRegisterGetClass(reg);
        const string reg_string = ZydisRegisterGetString(reg);

        if (get_a_to_b().contains(reg)) {
            // This is a register A
            scratch_register = get_a_to_b().at(reg);
        } else if (get_class_to_reg().contains(regClass)) {
            // This is not a register A
            scratch_register = get_class_to_reg().at(regClass);
        } else {
            // Unexpected register
            Log::log("Unexpected register: " + reg_string, ErrorLevel::SEV);
            return {};
        }

        scratch_register_string = ZydisRegisterGetString(scratch_register);

        if (!get_scratch_to_64().contains(scratch_register_string)) {
            Log::log("Unexpected scratch register: " + scratch_register_string, ErrorLevel::SEV);
            return {};
        }

        address_register_string = string_contains(reg_string, "r15") ? "r14" : "r15";
        second_operand_string = reg_string;
    } else {
        Log::log("No translation support for such instruction", ErrorLevel::SEV);
        return {};
    }

    const auto operand1 = instruction.startsWithDisplacement() ? scratch_register_string : second_operand_string;
    const auto operand2 = instruction.startsWithDisplacement() ? second_operand_string : scratch_register_string;

    TranslationResult result;
    result.instruction = mnemonic + " " + operand1 + ", " + operand2;
    result.scratch_register = scratch_register_string;
    result.address_register = address_register_string;

    return {result};
}

/**
 * Generates a jump with full 64-bit absolute address without spoiling any registers
 */
std::vector<string> generateAbsoluteJump(uint64_t destination, uint16_t stack_clean_size) {
    std::vector<string> instructions;

    // Save rax
    instructions.emplace_back("push rax");

    // Load destination into rax
    instructions.emplace_back("mov rax, " + int_to_hex(destination));

    // Restore rax and set up the return address
    instructions.emplace_back("xchg [rsp], rax");

    // Finally, make the jump
    instructions.emplace_back("ret " + int_to_hex(stack_clean_size));

    return instructions;
}

/**
 * @returns address of the first instructions of the translation routine
 */
optional<uint64_t> x64Detour::generateTranslationRoutine(const Instruction& instruction, uint64_t resume_address) {
    // AsmTK parses strings for AsmJit, which generates the binary code.
    CodeHolder code;
    code.init(Environment{Arch::kX64});

    x86::Assembler assembler(&code);
    asmtk::AsmParser parser(&assembler);

    // Stores vector of instruction strings that comprise translation routine
    std::vector<string> translation;

    // LEA is special case, it doesn't need dereferenced like the sequences below always generate
    // TODO: handle LEA's that do actual math, we assume the LEA is always constant right now

    // ALWAYS: Avoid spoiling the shadow space
    translation.emplace_back("lea rsp, [rsp - 0x80]");
    if (instruction.getMnemonic() == "lea") { // lea rax, ds:[0x00007FFD4FFDC400]
        uint64_t relativeDest = instruction.getRelativeDestination();
        const string reg_string = ZydisRegisterGetString(instruction.getRegister());

        // translate the relative LEA into a fixed MOV, using same register and it's computed relative address
        translation.emplace_back("mov " + reg_string + ", " + int_to_hex(relativeDest));
    } else {
        const auto result = translate_instruction(instruction);
        if (!result) {
            return {};
        }

        auto [translated_instruction, scratch_register, address_register] = *result;

        const auto& scratch_register_64 = get_scratch_to_64().at(scratch_register);

        // Save the scratch register
        translation.emplace_back("push " + scratch_register_64);

        // Save the address holder register
        translation.emplace_back("push " + address_register);

        // Load the destination address into the address holder register
        const auto destination = int_to_hex(instruction.getDestination(accessor()));
        translation.emplace_back("mov " + address_register + ", " + destination);

        // Load the destination content into scratch register
        translation.emplace_back("mov " + scratch_register + ", [" + address_register + "]");

        // Replace RIP-relative instruction
        translation.emplace_back(translated_instruction);

        // Store the scratch register content into the destination, if necessary
        if (instruction.startsWithDisplacement() && get_instructions_to_store().contains(instruction.getMnemonic())) {
            translation.emplace_back("mov [" + address_register + "], " + scratch_register_64);
        }

        // Restore the memory holder register
        translation.emplace_back("pop " + address_register);

        // Restore the scratch register
        translation.emplace_back("pop " + scratch_register_64);
    }

    // ALWAYS: Jump back to trampoline, ret cleans up the lea from earlier
    // we do it this way to ensure pushing our return address doesn't overwrite shadow space
    const auto jump_instructions = generateAbsoluteJump(resume_address, 0x80);
    translation.insert(translation.end(), jump_instructions.begin(), jump_instructions.end());

    // Join all instructions into one string delimited by newlines
    std::ostringstream translation_stream;
    std::copy(translation.begin(), translation.end(), std::ostream_iterator<string>(translation_stream, "\n"));
    const auto translation_string = translation_stream.str();

    Log::log("Translation:\n" + translation_string + "\n", ErrorLevel::INFO);

    // Parse the instructions via AsmTK
    if (auto error = parser.parse(translation_string.c_str())) {
        Log::log(string("AsmTK error: ") + DebugUtils::errorAsString(error), ErrorLevel::SEV);
        return {};
    }

    // Generate the binary code via AsmJit, allocate target memory, relocate, and write through accessor
    if (auto error = code.flatten()) {
        Log::log(string("AsmJit flatten error: ") + DebugUtils::errorAsString(error), ErrorLevel::SEV);
        return {};
    }

    const size_t codeSize = code.codeSize();
    auto optAddr = allocator().allocate(codeSize, 16);
    if (!optAddr) {
        Log::log("Failed to allocate memory for translation routine", ErrorLevel::SEV);
        return {};
    }
    const uint64_t translation_address = *optAddr;

    if (auto error = code.relocateToBase(translation_address)) {
        allocator().free(translation_address, codeSize);
        Log::log(string("AsmJit relocate error: ") + DebugUtils::errorAsString(error), ErrorLevel::SEV);
        return {};
    }

    std::vector<uint8_t> flattened(codeSize);
    if (auto error = code.copyFlattenedData(flattened.data(), codeSize)) {
        allocator().free(translation_address, codeSize);
        Log::log(string("AsmJit copy error: ") + DebugUtils::errorAsString(error), ErrorLevel::SEV);
        return {};
    }

    MemoryProtector prot(translation_address, codeSize, ProtFlag::RWX, accessor(), false);
    if (!prot.isGood()) {
        allocator().free(translation_address, codeSize);
        Log::log("Failed to protect translation routine memory", ErrorLevel::SEV);
        return {};
    }

    if (!accessor().mem_copy(translation_address, reinterpret_cast<uint64_t>(flattened.data()), codeSize)) {
        allocator().free(translation_address, codeSize);
        Log::log("Failed to copy translation routine into target memory", ErrorLevel::SEV);
        return {};
    }

    m_translationAllocations.push_back({translation_address, codeSize});

    Log::log("Translation address: " + int_to_hex(translation_address) + "\n", ErrorLevel::INFO);

    return {translation_address};
}

/**
 * Makes an instruction with stored absolute address, but sets the instruction as relative
 * to fit into the existing entry-table logic
 */
Instruction makeRelJmpWithAbsDest(const uint64_t address, const uint64_t abs_destination) {
    Instruction::Displacement disp{};
    disp.Absolute = abs_destination;
    Instruction instruction(
        address, disp, 1, true, false, {0xE9, 0, 0, 0, 0}, "jmp", int_to_hex(abs_destination), Mode::x64
    );
    instruction.setDisplacementSize(4);
    instruction.setHasDisplacement(true);

    return instruction;
}

bool x64Detour::makeTrampoline(insts_t& prologue, insts_t& outJmpTable) {
    assert(!prologue.empty());
    assert(!m_trampoline);

    const uint64_t prolStart = prologue.front().getAddress();
    const uint16_t prolSz = calcInstsSz(prologue);
    const uint8_t destHldrSz = 8;

    /** Make a guess for the number entries we need so we can try to allocate a trampoline. The allocation
	address will change each attempt, which changes delta, which changes the number of needed entries. So
	we just try until we hit that lucky number that works

	The relocation could also because of data operations too. But that's specific to the function and can't
	work again on a retry (same function, duh). Return immediately in that case.**/
    insts_t instsNeedingEntry;
    insts_t instsNeedingReloc;
    insts_t instsNeedingTranslation;
    insts_t instsNeedingAbsJmps;
    int64_t delta;

    uint8_t neededEntryCount = std::max((uint8_t) instsNeedingEntry.size(), (uint8_t) 5);

    const auto jmp_size = getMinJmpSize() + destHldrSz;
    const auto alignment_pad_size = 7; //extra bytes for dest-holders 8 bytes alignment

    // prol + jmp back to prol + N * jmpEntries + align pad
    m_trampolineSz = (uint16_t) (prolSz + jmp_size * (1 + neededEntryCount) + alignment_pad_size);

    auto optTramp = allocator().allocate(m_trampolineSz, 8);
    if (!optTramp) {
        Log::log("Failed to allocate trampoline memory", ErrorLevel::SEV);
        m_trampolineSz = 0;
        return false;
    }

    m_trampoline = *optTramp;
    delta = m_trampoline - prolStart;

    buildRelocationList(prologue, prolSz, delta, instsNeedingEntry, instsNeedingReloc, instsNeedingTranslation);
    if(!instsNeedingEntry.empty()) {
        Log::log("Instructions needing entry:\n" + instsToStr(instsNeedingEntry, accessor()) + "\n", ErrorLevel::INFO);
    }
    if(!instsNeedingReloc.empty()) {
        Log::log("Instructions needing relocation:\n" + instsToStr(instsNeedingReloc, accessor()) + "\n", ErrorLevel::INFO);
    }
    if(!instsNeedingTranslation.empty()) {
        Log::log("Instructions needing translation:\n" + instsToStr(instsNeedingTranslation, accessor()) + "\n", ErrorLevel::INFO);
        PLH_SET_DIAGNOSTIC(Diagnostic::TranslatedInstructions);
    }

    Log::log("Trampoline address: " + int_to_hex(m_trampoline), ErrorLevel::INFO);

    for (auto& instruction: instsNeedingTranslation) {
        const auto inst_offset = instruction.getAddress() - prolStart;
        // Address of the instruction that follows the problematic instruction
        const uint64_t resume_address = m_trampoline + inst_offset + instruction.size();
        auto opt_translation_address = generateTranslationRoutine(instruction, resume_address);
        if (!opt_translation_address) {
            freeAllocations();
            allocator().free(m_trampoline, m_trampolineSz);
            m_trampoline = 0;
            m_trampolineSz = 0;
            return false;
        }

        // replace the rip-relative instruction with jump to translation
        auto inst_iterator = std::find(prologue.begin(), prologue.end(), instruction);
        const auto jump = makeRelJmpWithAbsDest(instruction.getAddress(), *opt_translation_address);
        *inst_iterator = jump;
        instsNeedingEntry.push_back(jump);
        instsNeedingAbsJmps.push_back(jump);

        // nop the garbage bytes if necessary.
        const auto nop_size = (uint16_t) (instruction.size() - jump.size());
        if (nop_size < 1) {
            continue;
        }

        const auto nop_base = jump.getAddress() + jump.size();
        for (auto&& nop : make_nops(nop_base, nop_size)) {
            if (inst_iterator == prologue.end()) {
                prologue.push_back(nop);
                inst_iterator = prologue.end();
            } else {
                // insert after current instruction
                inst_iterator = prologue.insert(inst_iterator + 1, nop);
            }
        }
    }

    MemoryProtector prot(m_trampoline, m_trampolineSz, ProtFlag::R | ProtFlag::W | ProtFlag::X, accessor(), false);

    // Insert jmp from trampoline -> prologue after overwritten section
    const uint64_t jmpToProlAddr = m_trampoline + prolSz;

    const auto trampoline_end = m_trampoline + m_trampolineSz;
    // & ~0x7 for 8 bytes align for performance.
    const uint64_t jmpHolderCurAddr = (trampoline_end - destHldrSz) & ~alignment_pad_size;
    const auto jmpToProl = makex64MinimumJump(jmpToProlAddr, prolStart + prolSz, jmpHolderCurAddr);

    Log::log("Jmp To Prol:\n" + instsToStr(jmpToProl, accessor()) + "\n", ErrorLevel::INFO);
    ZydisDisassembler::writeEncoding(jmpToProl, accessor());

    // each jmp tbl entries holder is one slot down from the previous (lambda holds state)
    const auto makeJmpFn = [&, captureAddress = jmpHolderCurAddr](uint64_t a, Instruction& inst) mutable {
        captureAddress -= destHldrSz;
        assert(captureAddress > (uint64_t) m_trampoline && (captureAddress + destHldrSz) < trampoline_end);

        // move inst to trampoline and point instruction to entry
        const bool isIndirectCall = inst.isCalling() && inst.isIndirect();
        const bool isAbsJmp = vector_contains(instsNeedingAbsJmps, inst);
        auto oldDest = isAbsJmp ? inst.getAbsoluteDestination() : inst.getDestination(accessor());
        inst.setAddress(inst.getAddress() + delta);
        inst.setDestination(isIndirectCall ? captureAddress : a);

        // ff 25 indirect call re-written to point at dest-holder.
        // e8 direct call, or jmps of any kind point to literal jmp instruction
        return isIndirectCall
               ? makex64DestHolder(oldDest, captureAddress)
               : makex64MinimumJump(a, oldDest, captureAddress);
    };

    const uint64_t jmpTblStart = jmpToProlAddr + getMinJmpSize();
    outJmpTable = relocateTrampoline(prologue, jmpTblStart, delta, makeJmpFn, instsNeedingReloc, instsNeedingEntry);

    return true;
}

}
