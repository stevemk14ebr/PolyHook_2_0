#include "polyhook2/Detour/ADetour.hpp"

#include <cmath>
#include <cstddef>
#include <limits>

namespace PLH {

DefaultDetourAllocator::DefaultDetourAllocator()
    : m_rangeAllocator(8, 100) {}

bool DefaultDetourAllocator::supportsBoundedAllocation() const {
    return boundedAllocSupported();
}

std::optional<uint64_t> DefaultDetourAllocator::allocate(
    size_t size,
    size_t alignment,
    std::optional<uint64_t> anchor,
    uint64_t maxDistance
) {
    if (anchor.has_value()) {
        if (!boundedAllocSupported() || size > 8 || alignment > 8) {
            return std::nullopt;
        }

        const uint64_t range = maxDistance ? maxDistance : 0x7ff80000ULL;
        const uint64_t rawBelow = (*anchor > range) ? (*anchor - range) : 0x80000ULL;
        const uint64_t rawAbove = (*anchor < (std::numeric_limits<uint64_t>::max() - range))
            ? (*anchor + range)
            : 0xfffffffffff80000ULL;

        const auto max = AlignDownwards(rawAbove, getPageSize());
        const auto min = AlignDownwards(rawBelow, getPageSize());

        auto region = (uint64_t) m_rangeAllocator.allocate(min, max);
        if (!region) {
            return std::nullopt;
        }
        if (region < min || region >= max) {
            // Workaround for WINE bug, VirtualAlloc2 does not return region in the correct range (always?)
            // see: https://github.com/stevemk14ebr/PolyHook_2_0/pull/168
            m_rangeAllocator.deallocate(region);
            return std::nullopt;
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        m_rangedAllocs.insert(region);
        return region;
    }

    const size_t allocSize = size ? size : 1;
    if (alignment <= alignof(std::max_align_t)) {
        auto* ptr = new (std::nothrow) uint8_t[allocSize];
        if (!ptr) {
            return std::nullopt;
        }
        return reinterpret_cast<uint64_t>(ptr);
    }

    void* ptr = ::operator new(allocSize, std::align_val_t{alignment}, std::nothrow);
    if (!ptr) {
        return std::nullopt;
    }

    const uint64_t addr = reinterpret_cast<uint64_t>(ptr);
    std::lock_guard<std::mutex> lock(m_mutex);
    m_alignedAllocs[addr] = alignment;
    return addr;
}

void DefaultDetourAllocator::free(uint64_t address, size_t size) {
    if (!address) {
        return;
    }

    size_t alignment = 0;
    bool isRanged = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_rangedAllocs.erase(address) > 0) {
            isRanged = true;
        } else if (auto it = m_alignedAllocs.find(address); it != m_alignedAllocs.end()) {
            alignment = it->second;
            m_alignedAllocs.erase(it);
        }
    }

    if (isRanged) {
        m_rangeAllocator.deallocate(address);
        return;
    }

    if (alignment) {
        ::operator delete(reinterpret_cast<void*>(address), size ? size : 1, std::align_val_t{alignment});
        return;
    }

    delete[] reinterpret_cast<uint8_t*>(address);
}

uint8_t Detour::getMaxDepth() const {
    return m_maxDepth;
}

void Detour::setMaxDepth(uint8_t maxDepth) {
    assert(maxDepth > 0 && "Max depth must be positive");
    m_maxDepth = maxDepth;
}

void Detour::setIsFollowCallOnFnAddress(bool value)
{
    m_isFollowCallOnFnAddress = value;
}

std::optional<insts_t> Detour::calcNearestSz(
    const insts_t& functionInsts,
    const uint64_t prolOvrwStartOffset,
    uint64_t& prolOvrwEndOffset
) {
    uint64_t prolLen = 0;
    insts_t instructionsInRange;

    // count instructions until at least length needed or func end
    bool endHit = false;
    for (const auto& inst: functionInsts) {
        prolLen += inst.size();
        instructionsInRange.push_back(inst);

        // only safe to overwrite pad bytes once end is hit
        if (endHit && !ZydisDisassembler::isPadBytes(inst))
            break;

        if (ZydisDisassembler::isFuncEnd(inst))
            endHit = true;

        if (prolLen >= prolOvrwStartOffset)
            break;
    }

    prolOvrwEndOffset = prolLen;
    if (prolLen >= prolOvrwStartOffset) {
        return instructionsInRange;
    }

    return std::nullopt;
}

bool Detour::followJmp(insts_t& functionInsts, const uint8_t curDepth) { // NOLINT(misc-no-recursion)
    if (functionInsts.empty()) {
        Log::log("Couldn't decompile instructions at followed jmp", ErrorLevel::WARN);
        return false;
    }

    if (curDepth >= m_maxDepth) {
        Log::log("Prologue jmp resolution hit max depth, prologue too deep", ErrorLevel::WARN);
        return false;
    }

    // not a branching instruction, no resolution needed
    if (!functionInsts.front().isBranching()) {
        return true;
    }

    if (!m_isFollowCallOnFnAddress) {
        Log::log("setting: Do NOT follow CALL on fnAddress", ErrorLevel::INFO);
        if (functionInsts.front().isCalling()) {
            Log::log("First assembly instruction is CALL", ErrorLevel::INFO);
            return true;
        }
    }

    const auto& firstInst = functionInsts.front();

    // Here we know that first instruction is call imm32.
    // But we first need to check if it is a special case #215. If it is, then we ignore it.
    if (getRoutineReturningSP(firstInst)) {
        Log::log("First assembly instruction is CALL, but to a routine reading SP. Skipping.", ErrorLevel::INFO);
        return true;
    }

    // Then we check for special case #217
    if (isCallInlineReturningSP(firstInst)) {
        Log::log("First assembly instruction is CALL, but to an inline routine reading SP. Skipping.", ErrorLevel::INFO);
        return true;
    }

    // might be a mem type like jmp rax, not supported
    if (!firstInst.hasDisplacement()) {
        Log::log("Branching instruction without displacement encountered", ErrorLevel::WARN);
        return false;
    }

    const uint64_t dest = firstInst.getDestination(accessor());
    functionInsts = m_disasm.disassemble(dest, dest, dest + 100, accessor());
    return followJmp(functionInsts, curDepth + 1); // recurse
}

bool Detour::expandProlSelfJmps(insts_t& prol, const insts_t& func, uint64_t& minProlSz, uint64_t& roundProlSz) const {
    uint64_t maxAddr = 0;
    const uint64_t prolStart = prol.front().getAddress();
    const branch_map_t& branchMap = m_disasm.getBranchMap();
    for (size_t i = 0; i < prol.size(); i++) {
        auto inst = prol.at(i);

        // is there a jump pointing at the current instruction?
        if (branchMap.find(inst.getAddress()) == branchMap.end())
            continue;

        insts_t srcs = branchMap.at(inst.getAddress());
        for (const auto& src: srcs) {
            const uint64_t srcEndAddr = src.getAddress() + src.size();
            if (srcEndAddr > maxAddr)
                maxAddr = srcEndAddr;
        }

        minProlSz = maxAddr - prolStart;

        // expand prol by one entry size, may fail if prol too small
        const auto prolOpt = calcNearestSz(func, minProlSz, roundProlSz);
        if (!prolOpt) {
            return false;
        }
        prol = *prolOpt; // False flag: LocalValueEscapesScope
    }

    return true;
}

void Detour::buildRelocationList(
    insts_t& prologue,
    const uint64_t roundProlSz,
    const int64_t delta,
    insts_t& instsNeedingEntry,
    insts_t& instsNeedingReloc,
    insts_t& instsNeedingTranslation
) const {
    assert(instsNeedingEntry.empty());
    assert(instsNeedingReloc.empty());
    assert(!prologue.empty());

    const uint64_t prolStart = prologue.front().getAddress();

    for (auto& inst: prologue) {
        if (!inst.hasDisplacement()) {
            continue; // Skip instructions that don't have relative displacement
        }
        const auto dispSzBits = (uint8_t) inst.getDispSize() * 8;
        // 2^(bitSz-1) give max val, and -1 because signed ex (int8_t [-128, 127] = [-2^7, 2^7 - 1]
        const auto maxInstDisp = (uint64_t) (std::pow(2, dispSzBits - 1) - 1.0);
        const auto absDelta = (uint64_t) std::llabs(delta);

        // types that change control flow
        if (inst.isBranching()) {
            const uint64_t dest = inst.getDestination(accessor());
            if (dest < prolStart || dest > prolStart + roundProlSz) {
                //indirect-call always needs an entry (only a dest-holder)
                //its destination cannot be used for relocating since it is already dereferenced.(ref: inst.getDestination)
                if (inst.isCalling() && inst.isIndirect()) {
                    instsNeedingEntry.push_back(inst);
                } else {
                    // can inst just be re-encoded or do we need a tbl entry
                    if (absDelta > maxInstDisp) {
                        instsNeedingEntry.push_back(inst);
                    } else {
                        instsNeedingReloc.push_back(inst);
                    }
                }
            }
        }

        // data operations (duplicated because clearer)
        if (!inst.isBranching()) { // Can this happen on 32-bit?
            if (absDelta > maxInstDisp) {
                /*
                 * EX: 48 8d 0d 96 79 07 00    lea rcx, [rip + 0x77996]
                 * If instruction is moved beyond displacement field width
                 * we can't fix the displacement. Hence, we add it to the list of
                 * instructions that need to be translated to equivalent ones.
                 */
                instsNeedingTranslation.push_back(inst);
            } else {
                instsNeedingReloc.push_back(inst);
            }
        }
    }
}

bool Detour::unHook() {
    if (!m_hooked) {
        Log::log("Detour unhook failed: no hook present", ErrorLevel::SEV);
        return false;
    }

    MemoryProtector prot(m_fnAddress, calcInstsSz(m_originalInsts), ProtFlag::R | ProtFlag::W | ProtFlag::X, accessor());
    ZydisDisassembler::writeEncoding(m_originalInsts, accessor());

    if (m_trampoline) {
        allocator().free(m_trampoline, m_trampolineSz);
        m_trampoline = 0;
        m_trampolineSz = 0;
    }

    // This code requires that m_userTrampVar is static or has global lifetime.
	// But there is no way for us to enforce such a requirement, apart from documenting it somewhere.
	// For example, if trampolineVariable is allocated on a stack, it will get corrupted after unhooking.
	// Still, there is no real need for Polyhook to manage user's trampoline variable.
	// It should be managed by the user instead.
    // if (m_userTrampVar != nullptr) {
    //    *m_userTrampVar = NULL;
	// }

    m_hooked = false;
    return true;
}

bool Detour::reHook() {
    MemoryProtector prot(m_fnAddress, m_hookSize, ProtFlag::RWX, accessor());
    ZydisDisassembler::writeEncoding(m_hookInsts, accessor());

    // Nop the space between jmp and end of prologue
    if (m_hookSize < m_nopProlOffset) {
        Log::log("hook size must not be larger than nop prologue offset", ErrorLevel::SEV);
        return false;
    }

    const auto nops = make_nops(m_fnAddress + m_nopProlOffset, m_nopSize);
    ZydisDisassembler::writeEncoding(nops, accessor());

    return true;
}

insts_t Detour::make_nops(uint64_t address, uint16_t size) const {
    if (size < 1) {
        return {};
    }

    static const uint8_t max_nop_size = 9;

    const auto make_nop_inst = [&](const std::vector<uint8_t>& bytes) {
        return Instruction(address, {0}, 0, false, false, bytes, "nop", "", getArchType());
    };

    // lambda updates the address for each created instruction
    const auto make_nop = [&](const uint8_t nop_size) {
        assert(nop_size <= max_nop_size);

        // https://stackoverflow.com/questions/25545470/long-multi-byte-nops-commonly-understood-macros-or-other-notation
        switch (nop_size) {
            case 1: return make_nop_inst({0x90});
            case 2: return make_nop_inst({0x66, 0x90});
            case 3: return make_nop_inst({0x0F, 0x1F, 0x00});
            case 4: return make_nop_inst({0x0F, 0x1F, 0x40, 0x00});
            case 5: return make_nop_inst({0x0F, 0x1F, 0x44, 0x00, 0x00});
            case 6: return make_nop_inst({0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00});
            case 7: return make_nop_inst({0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00});
            case 8: return make_nop_inst({0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00});
            default:return make_nop_inst({0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00});
        }
    };

    insts_t nops;

    auto max_nop_count = (int) (size / max_nop_size);
    auto remainder_nop_size = (uint8_t) (size % max_nop_size);

    for (int i = 0; i < max_nop_count; i++) {
        nops.emplace_back(make_nop(max_nop_size));
        address += max_nop_size;
    }

    if (remainder_nop_size) {
        nops.emplace_back(make_nop(remainder_nop_size));
    }

    return nops;
}

std::optional<insts_t> Detour::getRoutineReturningSP(const Instruction& callInst) {
    if (callInst.getMnemonic() != "call") {
        return std::nullopt;
    }

    const uint64_t routineAddress = callInst.getRelativeDestination();

    if ( // routine must not be const to enable automatic move
        auto routine = m_disasm.disassemble(routineAddress, routineAddress, routineAddress + 4, accessor());
        routine.size() == 2 &&
        routine[0].getMnemonic() == "mov" && routine[0].hasRegister() && routine[0].isReadingSP() &&
        routine[1].getMnemonic() == "ret"
    ) {
        return routine;
    }

    return std::nullopt;
}

bool Detour::isCallInlineReturningSP(const Instruction& callInst) {
    if (callInst.getMnemonic() != "call") {
        return false;
    }

    if (callInst.getDisplacement().Relative != 0) {
        return false;
    }

    const uint64_t nextAddress = callInst.getRelativeDestination();

    const auto nextInst = m_disasm.disassemble(nextAddress, nextAddress, nextAddress + 1, accessor());

    return
        nextInst.size() == 1 &&
        nextInst[0].getMnemonic() == "pop" &&
        nextInst[0].hasRegister();
}

}
