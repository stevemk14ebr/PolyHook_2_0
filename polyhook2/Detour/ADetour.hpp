//
// Created by steve on 4/2/17.
//

#pragma once

#include "polyhook2/PolyHookOs.hpp"
#include "polyhook2/ZydisDisassembler.hpp"
#include "polyhook2/MemProtector.hpp"
#include "polyhook2/ErrorLog.hpp"
#include "polyhook2/IHook.hpp"
#include "polyhook2/Enums.hpp"
#include "polyhook2/Misc.hpp"
#include "polyhook2/RangeAllocator.hpp"

#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <unordered_map>
#include <unordered_set>


/**
 * All of these methods must be transactional. That
 * is to say that if a function fails it will completely
 * restore any external and internal state to the same
 * it was when the function began.
 **/

namespace PLH {

class IDetourAllocator {
public:
    virtual ~IDetourAllocator() = default;

    virtual bool supportsBoundedAllocation() const {
        return true;
    }

    virtual std::optional<uint64_t> allocate(
        size_t size,
        size_t alignment,
        std::optional<uint64_t> anchor = std::nullopt,
        uint64_t maxDistance = 0
    ) = 0;

    virtual void free(uint64_t address, size_t size) = 0;
};

class DefaultDetourAllocator final : public IDetourAllocator {
public:
    DefaultDetourAllocator();

    bool supportsBoundedAllocation() const override;

    std::optional<uint64_t> allocate(
        size_t size,
        size_t alignment,
        std::optional<uint64_t> anchor = std::nullopt,
        uint64_t maxDistance = 0
    ) override;

    void free(uint64_t address, size_t size) override;

private:
    RangeAllocator m_rangeAllocator;
    std::mutex m_mutex;
    std::atomic<size_t> m_trackedCount{0};
    std::unordered_set<uint64_t> m_rangedAllocs;
    std::unordered_map<uint64_t, size_t> m_alignedAllocs;
};

class Detour : public PLH::IHook {
public:
    Detour(
        const uint64_t fnAddress,
        const uint64_t fnCallback,
        uint64_t* userTrampVar,
        Mode mode
    ) : m_fnAddress(fnAddress),
        m_fnCallback(fnCallback),
        m_userTrampVar(userTrampVar),
        m_disasm(ZydisDisassembler(mode)) {
        assert(fnAddress != 0 && "Function address cannot be null");
        assert(fnCallback != 0 && "Callback address cannot be null");
        assert(sizeof(*userTrampVar) == sizeof(uint64_t) && "Given trampoline holder is too small");
    }

    virtual ~Detour() {
        if (m_hooked) {
            unHook();
        } else {
            releaseHotpatchResources();
        }
    }

    virtual bool unHook() override;

    /**
    This is for restoring hook bytes if a 3rd party uninstalled them.
    DO NOT call this after unHook(). This may only be called after hook()
    but before unHook()
    **/
    bool reHook() override;

    HookType getType() const override {
        return HookType::Detour;
    }

    virtual Mode getArchType() const = 0;

    uint8_t getMaxDepth() const;

    void setMaxDepth(uint8_t maxDepth);

    void setIsFollowCallOnFnAddress(bool value);

    /**Prefer the hotpatch hooking scheme when the target function can be hotpatched. Hotpatch uses a
     * 2-byte short jump at the function entry and a 5- or 6-byte jump in adjacent padding (Microsoft's
     * /hotpatch + /FUNCTIONPADMIN layout, or alignment padding around tiny functions). If the function
     * cannot be hotpatched the normal detour scheme is used as a fallback. Even when disabled, hotpatch
     * is attempted as a fallback when the normal scheme fails, allowing tiny functions to be hooked.**/
    void setHotpatch(bool enabled);

    bool getHotpatch() const;

    bool setAllocator(std::shared_ptr<IDetourAllocator> alloc) {
        if (m_hooked) {
            return false;
        }
        m_allocator = alloc ? std::move(alloc) : std::make_shared<DefaultDetourAllocator>();
        return true;
    }

    IDetourAllocator& allocator() {
        return *m_allocator;
    }

    const IDetourAllocator& allocator() const {
        return *m_allocator;
    }


    /**
     * @return instructions of a routine if the provided instruction is a call instruction that calls a routine
     * which returns an address stored SP register, which refers to the address of the next instruction following
     * the call instruction. This is used to fix issue #215.
     * An example routine looks like this (eax could be any general-purpose register):
     * <code>
     * 8B 04 24 | mov eax, dword ptr [esp]
     * C3       | ret
     * </code>
     */
    std::optional<insts_t> getRoutineReturningSP(const Instruction& callInst);

    /**
     * @return true if the provided instruction is a call instruction which has next address being its destination
     * and which is followed by a `pop reg` instruction. This is used to fix issue #217.
     * An example inline routine looks like this (ebx could be any general-purpose register):
     * <code>
     * 0x59d57b24 | e8 00 00 00 00 | call 0x59D57B29 -> 59d57b29
     * 0x59d57b29 | 5b             | pop ebx
     * </code>
     */
    bool isCallInlineReturningSP(const Instruction& callInst);

protected:
    uint64_t m_fnAddress;
    uint64_t m_fnCallback;
    uint64_t* m_userTrampVar;
    ZydisDisassembler m_disasm;
    uint8_t m_maxDepth = 5;
    uint64_t m_trampoline = 0;
    uint16_t m_trampolineSz = 0;
    insts_t m_originalInsts;

    /*Save the instructions used for the hook so that we can re-write in rehook()
    Note: There's a nop range we store too so that it doesn't need to be re-calculated
    */
    insts_t m_hookInsts;
    uint16_t m_nopProlOffset = 0;
    uint16_t m_nopSize = 0;
    uint32_t m_hookSize = 0;
    bool m_isFollowCallOnFnAddress = true;  // whether follow 'CALL' destination
    std::shared_ptr<IDetourAllocator> m_allocator = std::make_shared<DefaultDetourAllocator>();

    struct HotpatchPlan {
        insts_t prologue;                // instructions relocated into the trampoline (may be expanded)
        uint64_t slot5Address = 0;       // 5-byte padding slot (for E9 rel32)
        uint64_t slot6Address = 0;       // 6-byte padding slot (for x64 /FUNCTIONPADMIN FF 25 rel32), 0 if unavailable
    };

    struct HotpatchState {
        uint64_t slotAddress = 0;
        uint8_t slotSize = 0;            // 5 (E9 rel32) or 6 (FF 25 rel32)
        uint64_t auxAddress = 0;         // optional 8-byte dest holder or 16-byte near stub
        uint16_t auxSize = 0;
        std::array<uint8_t, 2> originalEntryBytes{};
        std::array<uint8_t, 2> hookEntryBytes{};
        std::array<uint8_t, 6> originalSlotBytes{};
        std::array<uint8_t, 6> hookSlotBytes{};
    };

    /**Builds a hotpatch plan for the given function if the entry can be patched with a 2-byte
     * short jump and a 5- or 6-byte jump slot exists either in the padding before the function
     * (Microsoft /hotpatch + /FUNCTIONPADMIN layout) or in the padding after a tiny terminating function.**/
    std::optional<HotpatchPlan> planHotpatch(const insts_t& functionInsts);

    /**Applies the two-phase hotpatch write (5- or 6-byte slot jump first, then 2-byte entry jump)
     * and commits hook state only on success.**/
    bool applyHotpatch(uint64_t slotAddress, const insts_t& slotHookInsts, uint64_t auxAddr = 0, uint16_t auxSize = 0);

    /**Frees the trampoline and hotpatch stub allocations and clears hotpatch state.**/
    void releaseHotpatchResources();

    bool m_preferHotpatch = false;
    std::optional<HotpatchState> m_hotpatch;

    /**Walks the given vector of instructions and sets roundedSz to the lowest size possible that doesn't split any instructions and is greater than minSz.
    If end of function is encountered before this condition an empty optional is returned. Returns instructions in the range start to adjusted end**/
    static std::optional<insts_t> calcNearestSz(const insts_t& functionInsts, uint64_t minSz, uint64_t& roundedSz);

    /**If function starts with a jump follow it until the first non-jump instruction, recursively. This handles already hooked functions
    and also compilers that emit jump tables on function call. Returns true if resolution was successful (nothing to resolve, or resolution worked),
    false if resolution failed.**/
    bool followJmp(insts_t& functionInsts, uint8_t curDepth = 0);

    /**Expand the prologue up to the address of the last jmp that points back into the prologue. This
    is necessary because we modify the location of things in the prologue, so re-entrant jmps point
    to the wrong place. Therefore we move all of it to the trampoline where there is ample space to
    relocate and create jmp tbl entries**/
    bool expandProlSelfJmps(insts_t& prol,
        const insts_t& func,
        uint64_t& minProlSz,
        uint64_t& roundProlSz
    ) const;

    /**
     * Insert nops from [Base, Base+size).
     * Generates as many nop instructions as necessary to fill the give size.
     * This function ensures that generated nops won't be reused as a code cave by Polyhook.
     * Hence, it will never emit more than 8 0x90 single byte nops in a row.
     */
    insts_t make_nops(uint64_t address, uint16_t size) const;

    void buildRelocationList(
        insts_t& prologue,
        uint64_t roundProlSz,
        int64_t delta,
        insts_t& instsNeedingEntry,
        insts_t& instsNeedingReloc,
        insts_t& instsNeedingTranslation
    ) const;

    /**
     * Corrects displacement for IP-relative instructions
     * @return Jump table entries
     */
    template<typename MakeJmpFn>
    insts_t relocateTrampoline(
        insts_t& prologue,
        uint64_t jmpTblStart,
        const int64_t delta,
        MakeJmpFn makeJmp,
        const insts_t& instsNeedingReloc,
        const insts_t& instsNeedingEntry
    ) {
        uint64_t jmpTblCurAddr = jmpTblStart;
        insts_t jmpTblEntries;

        // MIGHT NEED TO REDO ALL THIS JUMP TABLE STUFF IT's CONFUSING - needlessly
        for (auto& inst: prologue) {

            if (std::find(instsNeedingEntry.begin(), instsNeedingEntry.end(), inst) != instsNeedingEntry.end()) {
                assert(inst.hasDisplacement());
                // make an entry pointing to where inst did point to
                auto entry = makeJmp(jmpTblCurAddr, inst);

                // Move to next entry, some jmp types can emit more than one instruction
                jmpTblCurAddr += calcInstsSz(entry);

                ZydisDisassembler::writeEncoding(entry, accessor());
                jmpTblEntries.insert(jmpTblEntries.end(), entry.begin(), entry.end());
            } else if (std::find(instsNeedingReloc.begin(), instsNeedingReloc.end(), inst) != instsNeedingReloc.end()) {
                assert(inst.hasDisplacement());

                const uint64_t instsOldDest = inst.getDestination(accessor());
                inst.setAddress(inst.getAddress() + delta);
                inst.setDestination(instsOldDest);
            } else {
                inst.setAddress(inst.getAddress() + delta);
            }

            ZydisDisassembler::writeEncoding(inst, accessor());
        }
        return jmpTblEntries;
    }
};

/** Before Hook:                                                After hook:
*
* --------fnAddress--------                                    --------fnAddress--------
* |    prologue           |                                   |    jmp fnCallback      | <- this may be an indirect jmp
* |    ...body...         |      ----> Converted into ---->   |    ...jump table...    | if it is, it reads the final
* |                       |                                   |    ...body...          |  dest from end of trampoline (optional indirect loc)
* |    ret                |                                   |    ret                 |
* -------------------------                                   --------------------------
*                                                                           ^ jump table may not exist.
*                                                                           If it does, and it uses indirect style
*                                                                           jumps then prologueJumpTable exists.
*                                                                           prologueJumpTable holds pointers
*                                                                           to where the indirect jump actually
*                                                                           lands.
*
*                               Created during hooking:
*                              --------Trampoline--------
*                              |     prologue            | Executes fnAddress's prologue (we overwrote it with jmp)
*                              |     jmp fnAddress.body  | Jmp back to first address after the overwritten prologue
*                              |  ...jump table...       | Long jmp table that short jmps in prologue point to
*                              |  optional indirect loc  | may or may not exist depending on jmp type we used
*                              --------------------------
*
*                              Conditionally exists:
*                              ----prologueJumpTable-----
*                              |    jump_holder1       | -> points into Trampoline.prologue
*                              |    jump_holder2       | -> points into Trampoline.prologue
*                              |       ...             |
*                              ------------------------
*
*
*                      Example jmp table (with an example prologue, this prologue lives in trampoline):
*
*        Prologue before fix:          Prologue after fix:
*        ------prologue-----           ------prologue----          ----jmp table----
*        push ebp                      push ebp                    jump_table.Entry1: long jmp original je address + 0x20
*        mov ebp, esp                  mov ebp, esp
*        cmp eax, 1                    cmp eax, 1
*        je 0x20                       je jump_table.Entry1
*
*        This jump table is needed because the original je instruction's displacement has a max vale of 0x80. It's
*        extremely likely that our Trampoline was not placed +-0x80 bytes away from fnAddress. Therefore we have
*        to add an intermediate long jmp so that the moved je will still jump to where it originally pointed. To
*        do this we insert a jump table at the end of the trampoline, there's N entrys where conditional jmp N points
*        to jump_table.EntryN.
*
*
*                          User Implements callback as C++ code
*                              --------fnCallback--------
*                              | ...user defined code... |
*                              |   return Trampoline     |
*                              |                         |
*                              --------------------------
* **/
}
