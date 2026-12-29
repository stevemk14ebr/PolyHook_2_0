//
// Created by steve on 7/5/17.
//
#include <format>

#include <asmtk/asmtk.h>
#include <asmjit/x86.h>

#include "polyhook2/Detour/x86Detour.hpp"

#include "./InternalUtils.hpp"

namespace PLH {

x86Detour::x86Detour(const uint64_t fnAddress, const uint64_t fnCallback, uint64_t* userTrampVar)
    : Detour(fnAddress, fnCallback, userTrampVar, getArchType()) {
}

Mode x86Detour::getArchType() const {
    return Mode::x86;
}

x86Detour::detour_scheme_t x86Detour::getDetourScheme() const {
    return m_detourScheme;
}

void x86Detour::setDetourScheme(const detour_scheme_t scheme) {
    m_detourScheme = scheme;
}

const char* x86Detour::printDetourScheme(const detour_scheme_t scheme) {
    switch (scheme) {
    case INLINE: return "INLINE";
    case MSVC_HOTPATCH: return "MSVC_HOTPATCH";
    case RECOMMENDED: return "RECOMMENDED";
    default: return "UNKNOWN";
    }
}

uint8_t getJmpSize() {
    return 5;
}

bool x86Detour::fixCallRoutineReturningSP(Instruction& callInst, const insts_t& routine) {
    Log::log(
        "Fixing special case [call routine returning ESP]:\n" + instsToStr(std::vector{callInst}, accessor()),
        ErrorLevel::INFO
    );

    const auto destReg = routine[0].getOperands().substr(0, 3);
    const uint32_t originalAddress = callInst.getAddress();
    const uint32_t originalNextAddress = originalAddress + callInst.size();

    // AsmTK parses strings for AsmJit, which generates the binary code.
    asmjit::CodeHolder code;
    code.init(asmjit::Environment{asmjit::Arch::kX86});

    asmjit::x86::Assembler assembler(&code);
    asmtk::AsmParser parser(&assembler);

    // Parse the instructions via AsmTK
    if (const auto error = parser.parse(std::format("mov {}, {:#x}", destReg, originalNextAddress).c_str())) {
        Log::log(std::format("AsmTK error: {}", asmjit::DebugUtils::errorAsString(error)), ErrorLevel::SEV);
        return false;
    }

    if (const auto error = code.flatten()) {
        Log::log(std::format("AsmJIT flatten error: {}", asmjit::DebugUtils::errorAsString(error)), ErrorLevel::SEV);
        return false;
    }

    std::vector<uint8_t> buf(code.codeSize());
    if (const auto error = code.copyFlattenedData(buf.data(), buf.size())) {
        Log::log(std::format("AsmJIT copy error: {}", asmjit::DebugUtils::errorAsString(error)), ErrorLevel::SEV);
        return false;
    }

    // Replace `call rel32` instruction with `mov reg, imm32`. Both are 5 bytes long.
    MemAccessor hostAccessor;
    const uint64_t movAddress = reinterpret_cast<uint64_t>(buf.data());
    callInst = m_disasm.disassemble(movAddress, movAddress, movAddress + callInst.size(), hostAccessor)[0];
    callInst.setAddress(originalAddress);

    return true;
}

bool x86Detour::fixCallInlineReturningSP(Instruction& callInst) {
    Log::log(
        "Fixing special case [call inline returning ESP]:\n" + instsToStr(std::vector{callInst}, accessor()),
        ErrorLevel::INFO
    );

    const uint32_t originalAddress = callInst.getAddress();
    const uint32_t originalNextAddress = originalAddress + callInst.size();

    // AsmTK parses strings for AsmJit, which generates the binary code.
    asmjit::CodeHolder code;
    code.init(asmjit::Environment{asmjit::Arch::kX86});

    asmjit::x86::Assembler assembler(&code);
    asmtk::AsmParser parser(&assembler);

    // Parse the instructions via AsmTK
    if (const auto error = parser.parse(std::format("push {:#x}", originalNextAddress).c_str())) {
        Log::log(std::format("AsmTK error: {}", asmjit::DebugUtils::errorAsString(error)), ErrorLevel::SEV);
        return false;
    }

    if (const auto error = code.flatten()) {
        Log::log(std::format("AsmJIT flatten error: {}", asmjit::DebugUtils::errorAsString(error)), ErrorLevel::SEV);
        return false;
    }

    std::vector<uint8_t> buf(code.codeSize());
    if (const auto error = code.copyFlattenedData(buf.data(), buf.size())) {
        Log::log(std::format("AsmJIT copy error: {}", asmjit::DebugUtils::errorAsString(error)), ErrorLevel::SEV);
        return false;
    }

    // Replace `call rel32` instruction with `push imm32`. Both are 5 bytes long.
    MemAccessor hostAccessor;
    const uint64_t pushAddress = reinterpret_cast<uint64_t>(buf.data());
    callInst = m_disasm.disassemble(pushAddress, pushAddress, pushAddress + callInst.size(), hostAccessor)[0];
    callInst.setAddress(originalAddress);

    return true;
}

/**
 * @param prologue Must be before any relocations/translations were made
 */
bool x86Detour::fixSpecialCases(insts_t& prologue) {
    for (auto& instruction: prologue) {
        if (const auto routine = getRoutineReturningSP(instruction)) {
            // Fix for #215 https://github.com/stevemk14ebr/PolyHook_2_0/issues/215
            if (!fixCallRoutineReturningSP(instruction, *routine)) {
                return false;
            }
            PLH_SET_DIAGNOSTIC(Diagnostic::FixedCallToRoutineReadingSP);
        } else if (isCallInlineReturningSP(instruction)) {
            // Fix for #217 https://github.com/stevemk14ebr/PolyHook_2_0/issues/217
            if (!fixCallInlineReturningSP(instruction)) {
                return false;
            }
            PLH_SET_DIAGNOSTIC(Diagnostic::FixedInlineCallToReadSP);
        }
    }

    return true;
}

bool x86Detour::hook() {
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

    if ((m_detourScheme & detour_scheme_t::MSVC_HOTPATCH) != 0 && hookHotpatch(insts)) {
        return true;
    }

    if ((m_detourScheme & detour_scheme_t::INLINE) != 0 && hookDefault(insts)) {
        return true;
    }

    return false;
}

bool x86Detour::hookHotpatch(const insts_t& insts) {
    auto planOpt = planHotpatch(insts);
    if (!planOpt) {
        return false;
    }
    auto plan = std::move(*planOpt);

    Log::log("Hotpatch slot: " + int_to_hex(plan.slot5Address) + "\n", ErrorLevel::INFO);
    Log::log("Hotpatch prologue:\n" + instsToStr(plan.prologue, accessor()) + "\n", ErrorLevel::INFO);

    insts_t jmpTblOpt;
    if (!makeTrampoline(plan.prologue, jmpTblOpt)) {
        releaseHotpatchResources();
        return false;
    }

    auto tramp_instructions = m_disasm.disassemble(m_trampoline, m_trampoline, m_trampoline + m_trampolineSz, accessor());
    Log::log("Trampoline:\n" + instsToStr(tramp_instructions, accessor()) + "\n\n", ErrorLevel::INFO);
    if (!jmpTblOpt.empty()) {
        Log::log("Trampoline Jmp Tbl:\n" + instsToStr(jmpTblOpt, accessor()) + "\n\n", ErrorLevel::INFO);
    }

    const auto slotJump = makeRelJmp(plan.slot5Address, m_fnCallback, Mode::x86).front();
    if (!applyHotpatch(slotJump)) {
        releaseHotpatchResources();
        return false;
    }

    return true;
}

bool x86Detour::hookDefault(const insts_t& insts) {
    // --------------- END RECURSIVE JMP RESOLUTION ---------------------

    uint64_t minProlSz = getJmpSize(); // min size of patches that may split instructions
    uint64_t roundProlSz = minProlSz; // nearest size to min that doesn't split any instructions

    // find the prologue section we will overwrite with jmp + zero or more nops
    auto prologueOpt = calcNearestSz(insts, minProlSz, roundProlSz);
    if (!prologueOpt) {
        Log::log("Function too small to hook safely!", ErrorLevel::SEV);
        return false;
    }

    assert(roundProlSz >= minProlSz);
    auto prologue = *prologueOpt;

    if (!expandProlSelfJmps(prologue, insts, minProlSz, roundProlSz)) {
        Log::log("Function needs a prologue jmp table but it's too small to insert one", ErrorLevel::SEV);
        return false;
    }

    m_originalInsts = prologue;
    Log::log("Prologue to overwrite:\n" + instsToStr(prologue, accessor()) + "\n", ErrorLevel::INFO);

    // copy all the prologue stuff to trampoline
    insts_t jmpTblOpt;
    if (!makeTrampoline(prologue, jmpTblOpt)) {
        return false;
    }

    auto tramp_instructions = m_disasm.disassemble(m_trampoline, m_trampoline, m_trampoline + m_trampolineSz, accessor());
    Log::log("Trampoline:\n" + instsToStr(tramp_instructions, accessor()) + "\n\n", ErrorLevel::INFO);
    if (!jmpTblOpt.empty()) {
        Log::log("Trampoline Jmp Tbl:\n" + instsToStr(jmpTblOpt, accessor()) + "\n\n", ErrorLevel::INFO);
    }

    *m_userTrampVar = m_trampoline;
    m_hookSize = (uint32_t) roundProlSz;
    m_nopProlOffset = (uint16_t) minProlSz;

    MemoryProtector prot(m_fnAddress, m_hookSize, ProtFlag::RWX, accessor());

    m_hookInsts = makex86Jmp(m_fnAddress, m_fnCallback);
    Log::log("Hook instructions:\n" + instsToStr(m_hookInsts, accessor()) + "\n", ErrorLevel::INFO);
    ZydisDisassembler::writeEncoding(m_hookInsts, accessor());

    // Nop the space between jmp and end of prologue
    assert(m_hookSize >= m_nopProlOffset);
    m_nopSize = (uint16_t) (m_hookSize - m_nopProlOffset);
    const auto nops = make_nops(m_fnAddress + m_nopProlOffset, m_nopSize);
    ZydisDisassembler::writeEncoding(nops, accessor());

    m_hooked = true;
    return true;
}

bool x86Detour::makeTrampoline(insts_t& prologue, insts_t& trampolineOut) {
    assert(!prologue.empty());

    if (!fixSpecialCases(prologue)) {
        return false;
    }

    const uint64_t prolStart = prologue.front().getAddress();
    const uint16_t prolSz = calcInstsSz(prologue);

    /** Make a guess for the number entries we need so we can try to allocate a trampoline. The allocation
    address will change each attempt, which changes delta, which changes the number of needed entries. So
    we just try until we hit that lucky number that works.

    The relocation could also fail because of data operations too. But that's specific to the function and can't
    work again on a retry (same function, duh). Return immediately in that case.
    **/
    uint8_t neededEntryCount = 5;
    insts_t instsNeedingEntry;
    insts_t instsNeedingReloc;
    insts_t instsNeedingTranslation;

    uint16_t prevTrampolineSz = 0;
    uint8_t retries = 0;
    do {
        if (retries++ > 4) {
            if (m_trampoline) {
                allocator().free(m_trampoline, prevTrampolineSz);
                m_trampoline = 0;
                m_trampolineSz = 0;
            }
            Log::log("Failed to calculate trampoline information", ErrorLevel::SEV);
            return false;
        }

        if (m_trampoline) {
            allocator().free(m_trampoline, prevTrampolineSz);
            m_trampoline = 0;
            neededEntryCount = (uint8_t) instsNeedingEntry.size();
        }

        // prol + jmp back to prol + N * jmpEntries
        m_trampolineSz = (uint16_t) (prolSz + getJmpSize() + getJmpSize() * neededEntryCount);
        prevTrampolineSz = m_trampolineSz;
        auto optTramp = allocator().allocate(m_trampolineSz, 1);
        if (!optTramp) {
            Log::log("Failed to allocate trampoline memory", ErrorLevel::SEV);
            m_trampolineSz = 0;
            return false;
        }
        m_trampoline = *optTramp;

        const int64_t delta = m_trampoline - prolStart;

        buildRelocationList(prologue, prolSz, delta, instsNeedingEntry, instsNeedingReloc, instsNeedingTranslation);
    } while (instsNeedingEntry.size() > neededEntryCount);

    const int64_t delta = m_trampoline - prolStart;
    MemoryProtector prot(m_trampoline, m_trampolineSz, ProtFlag::R | ProtFlag::W | ProtFlag::X, accessor(), false);

    // Insert jmp from trampoline -> prologue after overwritten section
    const uint64_t jmpToProlAddr = m_trampoline + prolSz;
    const auto jmpToProl = makex86Jmp(jmpToProlAddr, prologue.front().getAddress() + prolSz);
    ZydisDisassembler::writeEncoding(jmpToProl, accessor());

    const auto makeJmpFn = [=, this](uint64_t a, Instruction& inst) mutable {
        // move inst to trampoline and point instruction to entry
        auto oldDest = inst.getDestination(accessor());
        inst.setAddress(inst.getAddress() + delta);
        inst.setDestination(a);

        return makex86Jmp(a, oldDest);
    };

    const uint64_t jmpTblStart = jmpToProlAddr + getJmpSize();
    trampolineOut = relocateTrampoline(prologue, jmpTblStart, delta, makeJmpFn, instsNeedingReloc, instsNeedingEntry);
    return true;
}

}
