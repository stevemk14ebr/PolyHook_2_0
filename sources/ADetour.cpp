#include "polyhook2/Detour/ADetour.hpp"

#include <cmath>
#include <cstddef>
#include <limits>

namespace PLH {

DefaultDetourAllocator::DefaultDetourAllocator()
    : m_rangeAllocator(16, 100) {}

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
        if (!boundedAllocSupported() || size > 16 || alignment > 16) {
            return std::nullopt;
        }

        const uint64_t range = maxDistance ? maxDistance : 0x7ff80000ULL;
        const uint64_t rawBelow = (*anchor > range) ? (*anchor - range) : 0x80000ULL;
        const uint64_t rawAbove = (*anchor < (std::numeric_limits<uint64_t>::max() - range))
            ? (*anchor + range)
            : 0xfffffffffff80000ULL;

        const auto max = AlignDownwards(rawAbove, getPageSize());
        const auto min = AlignUpwards(rawBelow, getPageSize());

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
        m_trackedCount.fetch_add(1, std::memory_order_release);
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
    m_trackedCount.fetch_add(1, std::memory_order_release);
    return addr;
}

void DefaultDetourAllocator::free(uint64_t address, size_t size) {
    if (!address) {
        return;
    }

    size_t alignment = 0;
    bool isRanged = false;
    if (m_trackedCount.load(std::memory_order_acquire) > 0) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_rangedAllocs.erase(address) > 0) {
            isRanged = true;
            m_trackedCount.fetch_sub(1, std::memory_order_release);
        } else if (auto it = m_alignedAllocs.find(address); it != m_alignedAllocs.end()) {
            alignment = it->second;
            m_alignedAllocs.erase(it);
            m_trackedCount.fetch_sub(1, std::memory_order_release);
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

void Detour::setHotpatch(bool enabled) {
    m_preferHotpatch = enabled;
}

bool Detour::getHotpatch() const {
    return m_preferHotpatch;
}

std::optional<Detour::HotpatchPlan> Detour::planHotpatch(const insts_t& functionInsts) {
    if (functionInsts.empty()) {
        return std::nullopt;
    }

    const auto& firstInst = functionInsts.front();
    const uint64_t fnAddress = firstInst.getAddress();
    const auto isInt3 = [](const Instruction& inst) {
        return inst.size() == 1 && inst.getBytes()[0] == 0xCC;
    };

    if (isInt3(firstInst)) {
        return std::nullopt;
    }

    // Microsoft /hotpatch guarantees the first instruction is at least 2 bytes (x86: mov edi, edi;
    // x64: any >=2-byte instruction such as `sub rsp, 28h`, `mov [rsp+8], rbx`, `66 90`), so the
    // 2-byte short jump stays inside a single instruction and never splits an adjacent instruction.
    // The one safe 1-byte entry case is a terminating instruction (`ret`) followed immediately by padding.
    const bool singleByteTerminator = firstInst.size() == 1 && ZydisDisassembler::isFuncEnd(firstInst);
    if (firstInst.size() < 2 && !singleByteTerminator) {
        return std::nullopt;
    }

    insts_t prologue;
    if (singleByteTerminator) {
        if (!m_disasm.isPadding(fnAddress + 1, 1, accessor(), false)) {
            return std::nullopt;
        }
        prologue.push_back(firstInst);
    } else {
        uint64_t minProlSz = 2;
        uint64_t roundProlSz = minProlSz;
        auto prologueOpt = calcNearestSz(functionInsts, minProlSz, roundProlSz);
        if (!prologueOpt) {
            return std::nullopt;
        }
        prologue = std::move(*prologueOpt);
        if (!expandProlSelfJmps(prologue, functionInsts, minProlSz, roundProlSz)) {
            return std::nullopt;
        }
    }

    uint64_t slot5Address = 0;
    uint64_t slot6Address = 0;

    // Microsoft /hotpatch + /FUNCTIONPADMIN layout: 6 bytes (x64) or 5 bytes (x86) of padding before entry.
    if (fnAddress >= 6 && m_disasm.isPadding(fnAddress - 6, 6, accessor())) {
        slot6Address = fnAddress - 6;
        slot5Address = fnAddress - 5;
    } else if (fnAddress >= 5 && m_disasm.isPadding(fnAddress - 5, 5, accessor())) {
        slot5Address = fnAddress - 5;
    }

    // Tiny straight-line terminating function followed by alignment padding (issue #202 style).
    if (slot5Address == 0) {
        if (singleByteTerminator) {
            // Byte at fnAddress + 1 is consumed by the 2-byte short jump; slot starts at fnAddress + 2.
            if (m_disasm.isPadding(fnAddress + 1, 7, accessor(), false)) {
                slot6Address = fnAddress + 2;
                slot5Address = fnAddress + 2;
            } else if (m_disasm.isPadding(fnAddress + 1, 6, accessor(), false)) {
                slot5Address = fnAddress + 2;
            }
        } else {
            uint64_t funcEndAddr = 0;
            for (const auto& inst : functionInsts) {
                const uint64_t instEnd = inst.getAddress() + inst.size();
                if (isInt3(inst) || instEnd - (fnAddress + 2) > 127) {
                    break;
                }
                if (ZydisDisassembler::isFuncEnd(inst)) {
                    funcEndAddr = instEnd;
                    break;
                }
                // Stop on internal branches so mid-function alignment padding is never mistaken
                // for inter-function padding.
                if (inst.isBranching()) {
                    break;
                }
            }

            if (funcEndAddr != 0) {
                if (m_disasm.isPadding(funcEndAddr, 6, accessor(), false)) {
                    slot6Address = funcEndAddr;
                    slot5Address = funcEndAddr;
                } else if (m_disasm.isPadding(funcEndAddr, 5, accessor(), false)) {
                    slot5Address = funcEndAddr;
                }
            }
        }
    }

    if (slot5Address == 0) {
        return std::nullopt;
    }

    HotpatchPlan plan;
    plan.prologue = std::move(prologue);
    plan.slot5Address = slot5Address;
    plan.slot6Address = slot6Address;
    return plan;
}

bool Detour::applyHotpatch(const uint64_t slotAddress, const insts_t& slotHookInsts, const uint64_t auxAddr, const uint16_t auxSize) {
    assert(slotHookInsts.size() == 1);
    const uint8_t slotSize = static_cast<uint8_t>(slotHookInsts.front().size());
    assert(slotSize == 5 || slotSize == 6);

    std::array<uint8_t, 2> originalEntryBytes{};
    size_t read = 0;
    if (!accessor().safe_mem_read(m_fnAddress, (uint64_t)originalEntryBytes.data(), originalEntryBytes.size(), read) || read != originalEntryBytes.size()) {
        return false;
    }

    std::array<uint8_t, 6> originalSlotBytes{};
    read = 0;
    if (!accessor().safe_mem_read(slotAddress, (uint64_t)originalSlotBytes.data(), slotSize, read) || read != slotSize) {
        return false;
    }

    const auto entryHookInsts = makeShortJmp(m_fnAddress, slotAddress, getArchType());

    std::array<uint8_t, 2> hookEntryBytes{};
    std::memcpy(hookEntryBytes.data(), entryHookInsts.front().getBytes().data(), hookEntryBytes.size());

    std::array<uint8_t, 6> hookSlotBytes{};
    std::memcpy(hookSlotBytes.data(), slotHookInsts.front().getBytes().data(), slotSize);

    Log::log("Hotpatch slot instructions:\n" + instsToStr(slotHookInsts, accessor()) + "\n", ErrorLevel::INFO);
    Log::log("Hotpatch entry instructions:\n" + instsToStr(entryHookInsts, accessor()) + "\n", ErrorLevel::INFO);

    // Write the slot jump first while the function entry is still intact, then arm the 2-byte entry jump.
    MemoryProtector slotProt(slotAddress, slotSize, ProtFlag::RWX, accessor());
    if (!slotProt.isGood()) {
        return false;
    }
    accessor().mem_copy(slotAddress, (uint64_t)hookSlotBytes.data(), slotSize);

    {
        MemoryProtector entryProt(m_fnAddress, hookEntryBytes.size(), ProtFlag::RWX, accessor());
        if (!entryProt.isGood()) {
            // Undo the slot write; the function entry was never modified.
            accessor().mem_copy(slotAddress, (uint64_t)originalSlotBytes.data(), slotSize);
            return false;
        }

        m_hotpatch = HotpatchState{
            slotAddress,
            slotSize,
            auxAddr,
            auxAddr ? auxSize : static_cast<uint16_t>(0),
            originalEntryBytes,
            hookEntryBytes,
            originalSlotBytes,
            hookSlotBytes
        };

        *m_userTrampVar = m_trampoline;
        accessor().mem_copy(m_fnAddress, (uint64_t)hookEntryBytes.data(), hookEntryBytes.size());
    }

    m_hooked = true;
    return true;
}

void Detour::releaseHotpatchResources() {
    if (m_trampoline) {
        allocator().free(m_trampoline, m_trampolineSz);
        m_trampoline = 0;
        m_trampolineSz = 0;
    }
    if (m_hotpatch && m_hotpatch->auxAddress) {
        allocator().free(m_hotpatch->auxAddress, m_hotpatch->auxSize);
    }
    m_hotpatch.reset();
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
        // only safe to overwrite pad bytes once end is hit
        if (endHit && !ZydisDisassembler::isPadBytes(inst))
            break;

        prolLen += inst.size();
        instructionsInRange.push_back(inst);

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

    // Returns terminate the function; there is nothing to follow.
    const auto& firstMnemonic = firstInst.getMnemonic();
    if (firstMnemonic == "ret" || firstMnemonic.find("iret") == 0) {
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

    if (m_hotpatch) {
        // Restore the 2-byte function entry first so no thread can reach the slot jump, then restore the padding.
        {
            MemoryProtector entryProt(m_fnAddress, m_hotpatch->originalEntryBytes.size(), ProtFlag::R | ProtFlag::W | ProtFlag::X, accessor());
            if (!entryProt.isGood()) {
                return false;
            }
            accessor().mem_copy(m_fnAddress, (uint64_t)m_hotpatch->originalEntryBytes.data(), m_hotpatch->originalEntryBytes.size());
        }
        {
            MemoryProtector slotProt(m_hotpatch->slotAddress, m_hotpatch->slotSize, ProtFlag::R | ProtFlag::W | ProtFlag::X, accessor());
            if (slotProt.isGood()) {
                accessor().mem_copy(m_hotpatch->slotAddress, (uint64_t)m_hotpatch->originalSlotBytes.data(), m_hotpatch->slotSize);
            }
        }

        releaseHotpatchResources();
        m_hooked = false;
        return true;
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
    if (m_hotpatch) {
        // Restore the slot jump before re-arming the 2-byte function entry.
        MemoryProtector slotProt(m_hotpatch->slotAddress, m_hotpatch->slotSize, ProtFlag::RWX, accessor());
        if (!slotProt.isGood()) {
            return false;
        }
        accessor().mem_copy(m_hotpatch->slotAddress, (uint64_t)m_hotpatch->hookSlotBytes.data(), m_hotpatch->slotSize);

        {
            MemoryProtector entryProt(m_fnAddress, m_hotpatch->hookEntryBytes.size(), ProtFlag::RWX, accessor());
            if (!entryProt.isGood()) {
                accessor().mem_copy(m_hotpatch->slotAddress, (uint64_t)m_hotpatch->originalSlotBytes.data(), m_hotpatch->slotSize);
                return false;
            }
            accessor().mem_copy(m_fnAddress, (uint64_t)m_hotpatch->hookEntryBytes.data(), m_hotpatch->hookEntryBytes.size());
        }
        return true;
    }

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
