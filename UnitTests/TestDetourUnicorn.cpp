#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <Catch.hpp>

#include "polyhook2/Detour/ADetour.hpp"
#include "polyhook2/Detour/x64Detour.hpp"
#include "polyhook2/Detour/x86Detour.hpp"
#include "polyhook2/ErrorLog.hpp"
#include "polyhook2/MemAccessor.hpp"

#include <asmjit/x86.h>
#include <unicorn/unicorn.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

namespace {

constexpr uint64_t UC_PAGE_SIZE = 0x1000;

constexpr uint64_t alignDown(uint64_t value, uint64_t alignment = UC_PAGE_SIZE) {
    return value & ~(alignment - 1);
}

constexpr uint64_t alignUp(uint64_t value, uint64_t alignment = UC_PAGE_SIZE) {
    return (value + alignment - 1) & ~(alignment - 1);
}

uint32_t toUcProt(PLH::ProtFlag prot) {
    uint32_t ucProt = UC_PROT_NONE;
    if (prot & PLH::ProtFlag::R) ucProt |= UC_PROT_READ;
    if (prot & PLH::ProtFlag::W) ucProt |= UC_PROT_WRITE;
    if (prot & PLH::ProtFlag::X) ucProt |= UC_PROT_EXEC;
    return ucProt;
}

PLH::ProtFlag fromUcProt(uint32_t ucProt) {
    if (ucProt == UC_PROT_NONE) {
        return PLH::ProtFlag::NONE;
    }
    PLH::ProtFlag prot = PLH::ProtFlag::UNSET;
    if (ucProt & UC_PROT_READ) prot = prot | PLH::ProtFlag::R;
    if (ucProt & UC_PROT_WRITE) prot = prot | PLH::ProtFlag::W;
    if (ucProt & UC_PROT_EXEC) prot = prot | PLH::ProtFlag::X;
    return prot;
}

std::vector<uc_mem_region> getSortedRegions(uc_engine* uc) {
    uc_mem_region* raw = nullptr;
    uint32_t count = 0;
    if (uc_mem_regions(uc, &raw, &count) != UC_ERR_OK || !raw) {
        return {};
    }
    std::vector<uc_mem_region> regions(raw, raw + count);
    uc_free(raw);
    std::sort(regions.begin(), regions.end(), [](const uc_mem_region& a, const uc_mem_region& b) {
        return a.begin < b.begin;
    });
    return regions;
}

class UnicornMemAccessor final : public PLH::MemAccessor {
public:
    struct ProtectCall {
        uint64_t addr;
        uint64_t size;
        PLH::ProtFlag prot;
    };

    explicit UnicornMemAccessor(uc_engine* uc)
        : m_uc(uc) {}

    bool mem_copy(uint64_t dest, uint64_t src, uint64_t size) const override {
        if (size == 0) {
            return true;
        }
        const bool ok = uc_mem_write(m_uc, dest, reinterpret_cast<const void*>(src), static_cast<size_t>(size)) == UC_ERR_OK;
        if (ok) {
            (void)uc_ctl_flush_tb(m_uc);
        }
        return ok;
    }

    bool safe_mem_write(uint64_t dest, uint64_t src, uint64_t size, size_t& written) const noexcept override {
        written = 0;
        if (size == 0) {
            return true;
        }
        const size_t avail = contiguousMappedBytes(dest, static_cast<size_t>(size), /*requireRead=*/false);
        if (avail == 0) {
            return false;
        }
        if (uc_mem_write(m_uc, dest, reinterpret_cast<const void*>(src), avail) != UC_ERR_OK) {
            return false;
        }
        (void)uc_ctl_flush_tb(m_uc);
        written = avail;
        return true;
    }

    bool safe_mem_read(uint64_t src, uint64_t dest, size_t size, size_t& read) const noexcept override {
        read = 0;
        if (size == 0) {
            return true;
        }
        const size_t avail = contiguousMappedBytes(src, size, /*requireRead=*/true);
        if (avail == 0) {
            return false;
        }
        if (uc_mem_read(m_uc, src, reinterpret_cast<void*>(dest), avail) != UC_ERR_OK) {
            return false;
        }
        read = avail;
        return true;
    }

    PLH::ProtFlag mem_protect(uint64_t dest, uint64_t size, PLH::ProtFlag newProtection, bool& status) const override {
        status = false;
        if (size == 0) {
            return PLH::ProtFlag::UNSET;
        }

        const PLH::ProtFlag oldProt = queryProtAt(dest);
        const uint64_t pageStart = alignDown(dest);
        const uint64_t pageEnd = alignUp(dest + size);
        const uint64_t alignedSize = pageEnd - pageStart;

        const uint32_t targetProt = toUcProt(newProtection);
        if (rangeHasExactProt(pageStart, pageEnd, targetProt)) {
            status = true;
            std::lock_guard<std::mutex> lock(m_mutex);
            m_protectCalls.push_back({dest, size, newProtection});
            return oldProt;
        }

        // Flush TBs before uc_mem_protect (which splits/unmaps regions) to avoid
        // Unicorn 2.1.4 MSVC TB jump-list corruption during tb_invalidate_phys_range.
        (void)uc_ctl_flush_tb(m_uc);
        const uc_err err = uc_mem_protect(m_uc, pageStart, alignedSize, targetProt);
        status = (err == UC_ERR_OK);
        if (status) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_protectCalls.push_back({dest, size, newProtection});
        }
        return status ? oldProt : PLH::ProtFlag::UNSET;
    }

    PLH::ProtFlag queryProtAt(uint64_t addr) const {
        const auto regions = getSortedRegions(m_uc);
        for (const auto& r : regions) {
            if (addr >= r.begin && addr <= r.end) {
                return fromUcProt(r.perms);
            }
        }
        return PLH::ProtFlag::UNSET;
    }

    bool wasProtectedWith(uint64_t addr, PLH::ProtFlag flag) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return std::any_of(m_protectCalls.begin(), m_protectCalls.end(), [addr, flag](const ProtectCall& call) {
            return addr >= call.addr && addr < call.addr + call.size && (call.prot & flag);
        });
    }

private:
    bool rangeHasExactProt(uint64_t start, uint64_t end, uint32_t ucProt) const {
        if (start >= end) {
            return false;
        }
        const auto regions = getSortedRegions(m_uc);
        uint64_t cursor = start;
        while (cursor < end) {
            bool found = false;
            for (const auto& r : regions) {
                if (cursor >= r.begin && cursor <= r.end) {
                    if (r.perms != ucProt) {
                        return false;
                    }
                    const uint64_t next = (r.end == (std::numeric_limits<uint64_t>::max)())
                        ? end
                        : std::min<uint64_t>(r.end + 1, end);
                    if (next <= cursor) {
                        return false;
                    }
                    cursor = next;
                    found = true;
                    break;
                }
            }
            if (!found) {
                return false;
            }
        }
        return true;
    }

    size_t contiguousMappedBytes(uint64_t addr, size_t maxSize, bool requireRead) const noexcept {
        const auto regions = getSortedRegions(m_uc);
        uint64_t cursor = addr;
        size_t total = 0;
        while (total < maxSize) {
            bool found = false;
            for (const auto& r : regions) {
                if (cursor >= r.begin && cursor <= r.end) {
                    if (requireRead && !(r.perms & UC_PROT_READ)) {
                        return total;
                    }
                    const uint64_t span = (r.end - cursor) + 1;
                    const size_t step = static_cast<size_t>(std::min<uint64_t>(span, maxSize - total));
                    total += step;
                    cursor += step;
                    found = true;
                    break;
                }
            }
            if (!found) {
                break;
            }
        }
        return total;
    }

    uc_engine* m_uc;
    mutable std::mutex m_mutex;
    mutable std::vector<ProtectCall> m_protectCalls;
};

class UnicornDetourAllocator final : public PLH::IDetourAllocator {
public:
    struct AllocBlock {
        uint64_t addr;
        uint64_t mappedSize;
        size_t requestedSize;
        bool ranged;
    };

    UnicornDetourAllocator(uc_engine* uc, uint64_t allocBase)
        : m_uc(uc), m_allocCursor(alignUp(allocBase)) {}

    bool supportsBoundedAllocation() const override {
        return true;
    }

    // Fail the N-th allocation (1-based) to test error handling cleanly, or 0 for unlimited.
    void failAtAllocation(size_t nth) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_failAtCall = nth;
    }

    std::optional<uint64_t> allocate(
        size_t size,
        size_t alignment,
        std::optional<uint64_t> anchor,
        uint64_t maxDistance
    ) override {
        std::lock_guard<std::mutex> lock(m_mutex);
        ++m_totalAllocAttempts;
        if (m_failAtCall != 0 && m_totalAllocAttempts >= m_failAtCall) {
            return std::nullopt;
        }

        const size_t effAlign = std::max<size_t>(alignment, 1);
        const uint64_t pageSizeRequired = alignUp(std::max<size_t>(size + effAlign - 1, UC_PAGE_SIZE));
        const auto regions = getSortedRegions(m_uc);

        uint64_t cand = 0;
        if (anchor.has_value()) {
            const uint64_t range = maxDistance ? maxDistance : 0x7ff80000ULL;
            const uint64_t rawMin = (*anchor > range) ? (*anchor - range) : 0x10000ULL;
            const uint64_t rawMax = (*anchor < ((std::numeric_limits<uint64_t>::max)() - range))
                ? (*anchor + range)
                : (std::numeric_limits<uint64_t>::max)();
            const uint64_t minBound = alignUp(std::max<uint64_t>(rawMin, 0x10000ULL));

            cand = minBound;
            for (const auto& r : regions) {
                if (r.end < cand) {
                    continue;
                }
                if (cand + pageSizeRequired <= r.begin) {
                    break;
                }
                cand = alignUp(r.end + 1);
            }

            if (cand < minBound || cand + pageSizeRequired - 1 > rawMax) {
                return std::nullopt;
            }
        } else {
            cand = m_allocCursor;
            while (true) {
                bool overlap = false;
                for (const auto& r : regions) {
                    if (!(cand + pageSizeRequired - 1 < r.begin || cand > r.end)) {
                        cand = alignUp(r.end + 1);
                        overlap = true;
                        break;
                    }
                }
                if (!overlap) {
                    break;
                }
            }
        }

        // Deliberately map without UC_PROT_EXEC: Detour must apply RWX protection via MemAccessor.
        if (uc_mem_map(m_uc, cand, pageSizeRequired, UC_PROT_READ | UC_PROT_WRITE) != UC_ERR_OK) {
            return std::nullopt;
        }

        if (!anchor.has_value()) {
            m_allocCursor = cand + pageSizeRequired;
        }
        m_allocs.push_back({cand, pageSizeRequired, size, anchor.has_value()});
        ++m_totalAllocs;
        return cand;
    }

    void free(uint64_t address, size_t /*size*/) override {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find_if(m_allocs.begin(), m_allocs.end(), [address](const AllocBlock& b) {
            return b.addr == address;
        });
        if (it == m_allocs.end()) {
            return;
        }
        // Flush TBs before unmapping to avoid Unicorn 2.1.4 MSVC TB jump-list corruption.
        (void)uc_ctl_flush_tb(m_uc);
        uc_mem_unmap(m_uc, it->addr, it->mappedSize);
        m_allocs.erase(it);
        ++m_totalFrees;
    }

    size_t liveAllocCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_allocs.size();
    }

    size_t liveRangedAllocCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return static_cast<size_t>(std::count_if(m_allocs.begin(), m_allocs.end(), [](const AllocBlock& b) {
            return b.ranged;
        }));
    }

    size_t totalAllocCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_totalAllocs;
    }

    size_t totalFreeCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_totalFrees;
    }

private:
    uc_engine* m_uc;
    mutable std::mutex m_mutex;
    uint64_t m_allocCursor;
    size_t m_failAtCall = 0;
    size_t m_totalAllocAttempts = 0;
    size_t m_totalAllocs = 0;
    size_t m_totalFrees = 0;
    std::vector<AllocBlock> m_allocs;
};

std::vector<uint8_t> assembleAt(
    asmjit::Arch arch,
    uint64_t baseAddr,
    const std::function<void(asmjit::x86::Assembler&)>& builder) {
    asmjit::CodeHolder code;
    REQUIRE(code.init(asmjit::Environment{arch}, baseAddr) == asmjit::kErrorOk);
    asmjit::x86::Assembler a(&code);
    builder(a);
    REQUIRE(code.flatten() == asmjit::kErrorOk);
    REQUIRE(code.relocateToBase(baseAddr) == asmjit::kErrorOk);
    std::vector<uint8_t> bytes(code.codeSize());
    REQUIRE(code.copyFlattenedData(bytes.data(), bytes.size()) == asmjit::kErrorOk);
    return bytes;
}

struct TraceRecorder {
    std::vector<uint64_t> pcs;

    bool visited(uint64_t addr) const {
        return std::find(pcs.begin(), pcs.end(), addr) != pcs.end();
    }
};

void traceCodeHook(uc_engine* /*uc*/, uint64_t address, uint32_t /*size*/, void* userData) {
    auto* rec = static_cast<TraceRecorder*>(userData);
    rec->pcs.push_back(address);
}

struct X64Harness {
    uc_engine* uc = nullptr;
    std::shared_ptr<UnicornMemAccessor> mem;
    std::shared_ptr<UnicornDetourAllocator> alloc;

    static constexpr uint64_t kCodeBase = 0x140000000ULL;
    static constexpr uint64_t kCodeSize = 0x10000ULL;
    static constexpr uint64_t kDataBase = 0x140100000ULL;
    static constexpr uint64_t kDataSize = 0x4000ULL;
    static constexpr uint64_t kStackBase = 0x7FF000000ULL;
    static constexpr uint64_t kStackSize = 0x10000ULL;
    static constexpr uint64_t kStopAddr = 0x14000FF00ULL;
    static constexpr uint64_t kCallbackAddr = 0x140008000ULL;
    static constexpr uint64_t kHitCounterAddr = kDataBase;
    static constexpr uint64_t kTrampSlotAddr = kDataBase + 8;

    explicit X64Harness(uint64_t allocBase = 0x200000000ULL) {
        REQUIRE(uc_open(UC_ARCH_X86, UC_MODE_64, &uc) == UC_ERR_OK);
        REQUIRE(uc_mem_map(uc, kCodeBase, kCodeSize, UC_PROT_ALL) == UC_ERR_OK);
        REQUIRE(uc_mem_map(uc, kDataBase, kDataSize, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK);
        REQUIRE(uc_mem_map(uc, kStackBase, kStackSize, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK);
        std::vector<uint8_t> hltFill(kCodeSize, 0xF4);
        REQUIRE(uc_mem_write(uc, kCodeBase, hltFill.data(), hltFill.size()) == UC_ERR_OK);

        mem = std::make_shared<UnicornMemAccessor>(uc);
        alloc = std::make_shared<UnicornDetourAllocator>(uc, allocBase);
    }

    ~X64Harness() {
        if (uc) {
            uc_close(uc);
        }
    }

    void attach(PLH::x64Detour& detour) const {
        detour.setMemAccessor(mem);
        detour.setAllocator(alloc);
    }

    void writeCallbackStub(uint64_t callbackAddr = kCallbackAddr, int32_t addReturnDelta = 0) {
        auto cbBytes = assembleAt(asmjit::Arch::kX64, callbackAddr, [addReturnDelta](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, kHitCounterAddr);
            a.inc(asmjit::x86::qword_ptr(asmjit::x86::rax));
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, kTrampSlotAddr);
            a.mov(asmjit::x86::rax, asmjit::x86::qword_ptr(asmjit::x86::rax));
            a.call(asmjit::x86::rax);
            a.lea(asmjit::x86::rsp, asmjit::x86::ptr(asmjit::x86::rsp, 0x28));
            if (addReturnDelta != 0) {
                a.lea(asmjit::x86::rax, asmjit::x86::ptr(asmjit::x86::rax, addReturnDelta));
            }
            a.ret();
        });
        REQUIRE(uc_mem_write(uc, callbackAddr, cbBytes.data(), cbBytes.size()) == UC_ERR_OK);
    }

    struct RunResult {
        uint64_t rax = 0;
        uint64_t rdx = 0;
        uint64_t rsp = 0;
        uint64_t rflags = 0;
        uint64_t hitCount = 0;
        TraceRecorder trace;
    };

    RunResult run(uint64_t entry, uint64_t trampVal = 0) {
        uint64_t zero = 0;
        REQUIRE(uc_mem_write(uc, kHitCounterAddr, &zero, sizeof(zero)) == UC_ERR_OK);
        REQUIRE(uc_mem_write(uc, kTrampSlotAddr, &trampVal, sizeof(trampVal)) == UC_ERR_OK);

        uint64_t rsp = kStackBase + kStackSize - 0x100;
        rsp -= 8;
        uint64_t retAddr = kStopAddr;
        REQUIRE(uc_mem_write(uc, rsp, &retAddr, sizeof(retAddr)) == UC_ERR_OK);
        REQUIRE(uc_reg_write(uc, UC_X86_REG_RSP, &rsp) == UC_ERR_OK);

        uint64_t rflags = 0x202;
        REQUIRE(uc_reg_write(uc, UC_X86_REG_RFLAGS, &rflags) == UC_ERR_OK);

        TraceRecorder trace;
        uc_hook hk = 0;
        REQUIRE(uc_hook_add(uc, &hk, UC_HOOK_CODE, reinterpret_cast<void*>(&traceCodeHook), &trace, 1, 0) == UC_ERR_OK);

        const uc_err err = uc_emu_start(uc, entry, kStopAddr, 0, 10000);
        // Flush TBs before uc_hook_del invalidates hooked regions (works around
        // Unicorn 2.1.4 MSVC atomic_cmpxchg reversal leaving tb->jmp_dest NULL).
        (void)uc_ctl_flush_tb(uc);
        uc_hook_del(uc, hk);
        REQUIRE(err == UC_ERR_OK);

        uint64_t rip = 0;
        REQUIRE(uc_reg_read(uc, UC_X86_REG_RIP, &rip) == UC_ERR_OK);
        REQUIRE(rip == kStopAddr);

        RunResult res;
        res.trace = std::move(trace);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_RAX, &res.rax) == UC_ERR_OK);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_RDX, &res.rdx) == UC_ERR_OK);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_RSP, &res.rsp) == UC_ERR_OK);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_RFLAGS, &res.rflags) == UC_ERR_OK);
        REQUIRE(uc_mem_read(uc, kHitCounterAddr, &res.hitCount, sizeof(res.hitCount)) == UC_ERR_OK);
        REQUIRE(res.rsp == kStackBase + kStackSize - 0x100);
        return res;
    }
};

struct X86Harness {
    uc_engine* uc = nullptr;
    std::shared_ptr<UnicornMemAccessor> mem;
    std::shared_ptr<UnicornDetourAllocator> alloc;

    static constexpr uint64_t kCodeBase = 0x10000000ULL;
    static constexpr uint64_t kCodeSize = 0x10000ULL;
    static constexpr uint64_t kDataBase = 0x10100000ULL;
    static constexpr uint64_t kDataSize = 0x4000ULL;
    static constexpr uint64_t kStackBase = 0x20000000ULL;
    static constexpr uint64_t kStackSize = 0x10000ULL;
    static constexpr uint64_t kStopAddr = 0x1000FF00ULL;
    static constexpr uint64_t kCallbackAddr = 0x10008000ULL;
    static constexpr uint64_t kHitCounterAddr = kDataBase;
    static constexpr uint64_t kTrampSlotAddr = kDataBase + 4;

    X86Harness() {
        REQUIRE(uc_open(UC_ARCH_X86, UC_MODE_32, &uc) == UC_ERR_OK);
        REQUIRE(uc_mem_map(uc, kCodeBase, kCodeSize, UC_PROT_ALL) == UC_ERR_OK);
        REQUIRE(uc_mem_map(uc, kDataBase, kDataSize, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK);
        REQUIRE(uc_mem_map(uc, kStackBase, kStackSize, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK);
        mem = std::make_shared<UnicornMemAccessor>(uc);
        alloc = std::make_shared<UnicornDetourAllocator>(uc, 0x30000000ULL);
    }

    ~X86Harness() {
        if (uc) {
            uc_close(uc);
        }
    }

    void attach(PLH::x86Detour& detour) const {
        detour.setMemAccessor(mem);
        detour.setAllocator(alloc);
    }

    void writeCallbackStub(int32_t addReturnDelta = 0) {
        auto cbBytes = assembleAt(asmjit::Arch::kX86, kCallbackAddr, [addReturnDelta](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::eax, static_cast<uint32_t>(kHitCounterAddr));
            a.inc(asmjit::x86::dword_ptr(asmjit::x86::eax));
            a.mov(asmjit::x86::eax, static_cast<uint32_t>(kTrampSlotAddr));
            a.mov(asmjit::x86::eax, asmjit::x86::dword_ptr(asmjit::x86::eax));
            a.call(asmjit::x86::eax);
            if (addReturnDelta != 0) {
                a.lea(asmjit::x86::eax, asmjit::x86::ptr(asmjit::x86::eax, addReturnDelta));
            }
            a.ret();
        });
        REQUIRE(uc_mem_write(uc, kCallbackAddr, cbBytes.data(), cbBytes.size()) == UC_ERR_OK);
    }

    struct RunResult {
        uint32_t eax = 0;
        uint32_t esp = 0;
        uint32_t eflags = 0;
        uint32_t hitCount = 0;
        TraceRecorder trace;
    };

    RunResult run(uint64_t entry, uint64_t trampVal = 0) {
        uint32_t zero = 0;
        uint32_t tramp32 = static_cast<uint32_t>(trampVal);
        REQUIRE(uc_mem_write(uc, kHitCounterAddr, &zero, sizeof(zero)) == UC_ERR_OK);
        REQUIRE(uc_mem_write(uc, kTrampSlotAddr, &tramp32, sizeof(tramp32)) == UC_ERR_OK);

        uint32_t esp = static_cast<uint32_t>(kStackBase + kStackSize - 0x100);
        esp -= 4;
        uint32_t retAddr = static_cast<uint32_t>(kStopAddr);
        REQUIRE(uc_mem_write(uc, esp, &retAddr, sizeof(retAddr)) == UC_ERR_OK);
        REQUIRE(uc_reg_write(uc, UC_X86_REG_ESP, &esp) == UC_ERR_OK);

        TraceRecorder trace;
        uc_hook hk = 0;
        REQUIRE(uc_hook_add(uc, &hk, UC_HOOK_CODE, reinterpret_cast<void*>(&traceCodeHook), &trace, 1, 0) == UC_ERR_OK);

        const uc_err err = uc_emu_start(uc, entry, kStopAddr, 0, 10000);
        // Flush TBs before uc_hook_del invalidates hooked regions (works around
        // Unicorn 2.1.4 MSVC atomic_cmpxchg reversal leaving tb->jmp_dest NULL).
        (void)uc_ctl_flush_tb(uc);
        uc_hook_del(uc, hk);
        REQUIRE(err == UC_ERR_OK);

        uint32_t eip = 0;
        REQUIRE(uc_reg_read(uc, UC_X86_REG_EIP, &eip) == UC_ERR_OK);
        REQUIRE(eip == static_cast<uint32_t>(kStopAddr));

        RunResult res;
        res.trace = std::move(trace);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_EAX, &res.eax) == UC_ERR_OK);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_ESP, &res.esp) == UC_ERR_OK);
        REQUIRE(uc_reg_read(uc, UC_X86_REG_EFLAGS, &res.eflags) == UC_ERR_OK);
        REQUIRE(uc_mem_read(uc, kHitCounterAddr, &res.hitCount, sizeof(res.hitCount)) == UC_ERR_OK);
        REQUIRE(res.esp == static_cast<uint32_t>(kStackBase + kStackSize - 0x100));
        return res;
    }
};

} // namespace

TEST_CASE("Unicorn emulated x64Detour schemes and lifecycle", "[Unicorn][x64Detour]") {
    SECTION("VALLOC2 scheme with RIP translation, back-ref loop, reHook, and unHook") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto SetRax = a.newLabel();
            auto Exit = a.newLabel();
            a.cmp(asmjit::x86::qword_ptr(asmjit::x86::rip, -11), 0x12345678);
            a.bind(SetRax);
            a.cmp(asmjit::x86::rax, 0x1337);
            a.je(Exit);
            a.mov(asmjit::x86::rax, 0x1337);
            a.jmp(SetRax);
            a.bind(Exit);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto baseline = h.run(fnAddr);
        REQUIRE(baseline.rax == 0x1337);
        REQUIRE(baseline.hitCount == 0);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);
        REQUIRE(tramp >= X64Harness::kCodeBase);
        REQUIRE(h.alloc->liveAllocCount() > 0);
        REQUIRE(h.alloc->liveRangedAllocCount() == 1);
        REQUIRE(h.mem->wasProtectedWith(tramp, PLH::ProtFlag::X));

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x1338);
        REQUIRE(hooked.trace.visited(X64Harness::kCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        REQUIRE(detour.reHook() == true);
        auto rehooked = h.run(fnAddr, tramp);
        REQUIRE(rehooked.hitCount == 1);
        REQUIRE(rehooked.rax == 0x1338);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);

        std::vector<uint8_t> restored(fnBytes.size());
        REQUIRE(uc_mem_read(h.uc, fnAddr, restored.data(), restored.size()) == UC_ERR_OK);
        REQUIRE(restored == fnBytes);

        auto afterUnhook = h.run(fnAddr);
        REQUIRE(afterUnhook.rax == 0x1337);
        REQUIRE(afterUnhook.hitCount == 0);
    }

    SECTION("INPLACE scheme on large function") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x1234567890123450ULL);
            a.mov(asmjit::x86::rbx, 0x6543210987654321ULL);
            a.mov(asmjit::x86::rcx, 0x1234567890ABCDEFULL);
            a.add(asmjit::x86::rax, 0x6);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);
        REQUIRE(detour.hook() == true);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x1234567890123457ULL);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        auto unhooked = h.run(fnAddr);
        REQUIRE(unhooked.rax == 0x1234567890123456ULL);
    }

    SECTION("INPLACE_SHORT scheme with RIP-relative translation") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/2);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.cmp(asmjit::x86::qword_ptr(asmjit::x86::rip, -11), 0x12345678);
            a.mov(asmjit::x86::rax, 0x1337);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE_SHORT);
        REQUIRE(detour.hook() == true);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x1339);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("CODE_CAVE scheme resolves INT3 cave via accessor for far callback") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x200;
        const uint64_t caveAddr = X64Harness::kCodeBase + 0x300;
        const uint64_t farCallbackAddr = 0x340008000ULL;
        REQUIRE(uc_mem_map(h.uc, farCallbackAddr, X64Harness::kDataSize, UC_PROT_ALL) == UC_ERR_OK);
        h.writeCallbackStub(farCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x100);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        const uint8_t retByte = 0xC3;
        REQUIRE(uc_mem_write(h.uc, caveAddr - 1, &retByte, 1) == UC_ERR_OK);
        std::vector<uint8_t> caveBytes(64, 0xCC);
        REQUIRE(uc_mem_write(h.uc, caveAddr, caveBytes.data(), caveBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, farCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::CODE_CAVE);
        REQUIRE(detour.hook() == true);

        uint64_t caveTarget = 0;
        REQUIRE(uc_mem_read(h.uc, caveAddr, &caveTarget, sizeof(caveTarget)) == UC_ERR_OK);
        REQUIRE(caveTarget == farCallbackAddr);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x101);
        REQUIRE(hooked.trace.visited(farCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("followJmp resolves indirect RIP-relative jump target via Instruction::getDestination(accessor)") {
        X64Harness h;
        const uint64_t thunkAddr = X64Harness::kCodeBase;
        const uint64_t iatSlotAddr = X64Harness::kDataBase + 0x100;
        const uint64_t bodyAddr = X64Harness::kCodeBase + 0x400;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/10);

        REQUIRE(uc_mem_write(h.uc, iatSlotAddr, &bodyAddr, sizeof(bodyAddr)) == UC_ERR_OK);

        // thunk: ff 25 <disp32> (jmp qword ptr [rip + disp32] -> iatSlotAddr)
        const int32_t disp = static_cast<int32_t>(iatSlotAddr - (thunkAddr + 6));
        std::vector<uint8_t> thunkBytes = {0xFF, 0x25, 0, 0, 0, 0};
        std::memcpy(&thunkBytes[2], &disp, sizeof(disp));
        REQUIRE(uc_mem_write(h.uc, thunkAddr, thunkBytes.data(), thunkBytes.size()) == UC_ERR_OK);

        auto bodyBytes = assembleAt(asmjit::Arch::kX64, bodyAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x50);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, bodyAddr, bodyBytes.data(), bodyBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(thunkAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto res = h.run(thunkAddr, tramp);
        REQUIRE(res.hitCount == 1);
        REQUIRE(res.rax == 0x50 + 10);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("Destructor unHooks and frees VALLOC2 holder, trampoline, and translation stubs") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.cmp(asmjit::x86::qword_ptr(asmjit::x86::rip, -11), 0x12345678);
            a.mov(asmjit::x86::rax, 0x1337);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        {
            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
            REQUIRE(detour.hook() == true);
            REQUIRE(h.alloc->liveAllocCount() >= 2);
            REQUIRE(h.alloc->liveRangedAllocCount() == 1);
            REQUIRE(h.run(fnAddr, tramp).rax == 0x1338);
        }

        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());

        std::vector<uint8_t> restored(fnBytes.size());
        REQUIRE(uc_mem_read(h.uc, fnAddr, restored.data(), restored.size()) == UC_ERR_OK);
        REQUIRE(restored == fnBytes);
        REQUIRE(h.run(fnAddr).rax == 0x1337);
    }
}

TEST_CASE("Unicorn emulated x64Detour RIP-relative translation", "[Unicorn][x64Detour][translation]") {
    X64Harness h;
    const uint64_t fnAddr = X64Harness::kCodeBase + 0x400;
    const uint64_t guestVarAddr = fnAddr + 0x100;
    h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/0);

    uint64_t initialVal = 0x12345678ULL;
    REQUIRE(uc_mem_write(h.uc, guestVarAddr, &initialVal, sizeof(initialVal)) == UC_ERR_OK);

    // [0..9]   81 05 <disp1> 00 01 00 00    add dword ptr [rip+disp1], 0x100
    // [10..16] 48 8D 15 <disp2>             lea rdx, [rip+disp2]
    // [17..27] 48 81 3D <disp3> 78 57 34 12 cmp qword ptr [rip+disp3], 0x12345778
    // [28..33] B8 37 13 00 00 C3            mov eax, 0x1337; ret
    std::vector<uint8_t> seq;
    auto pushDisp = [&](int32_t d) {
        uint8_t b[4];
        std::memcpy(b, &d, 4);
        seq.insert(seq.end(), b, b + 4);
    };
    seq.push_back(0x81);
    seq.push_back(0x05);
    pushDisp(static_cast<int32_t>(guestVarAddr - (fnAddr + 10)));
    seq.push_back(0x00);
    seq.push_back(0x01);
    seq.push_back(0x00);
    seq.push_back(0x00);
    seq.push_back(0x48);
    seq.push_back(0x8D);
    seq.push_back(0x15);
    pushDisp(static_cast<int32_t>(guestVarAddr - (fnAddr + 17)));
    seq.push_back(0x48);
    seq.push_back(0x81);
    seq.push_back(0x3D);
    pushDisp(static_cast<int32_t>(guestVarAddr - (fnAddr + 28)));
    seq.push_back(0x78);
    seq.push_back(0x57);
    seq.push_back(0x34);
    seq.push_back(0x12);
    seq.push_back(0xB8);
    seq.push_back(0x37);
    seq.push_back(0x13);
    seq.push_back(0x00);
    seq.push_back(0x00);
    seq.push_back(0xC3);

    REQUIRE(uc_mem_write(h.uc, fnAddr, seq.data(), seq.size()) == UC_ERR_OK);

    uint64_t tramp = 0;
    PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
    h.attach(detour);
    detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);
    REQUIRE(detour.hook() == true);
#ifdef PLH_DIAGNOSTICS
    REQUIRE(detour.hasDiagnostic(PLH::Diagnostic::TranslatedInstructions));
#endif
    REQUIRE(h.alloc->liveAllocCount() == 4); // trampoline + 3 translation stubs (add, lea, cmp)

    auto res = h.run(fnAddr, tramp);
    REQUIRE(res.hitCount == 1);
    REQUIRE(res.rax == 0x1337);
    REQUIRE(res.rdx == guestVarAddr);
    REQUIRE((res.rflags & (1ULL << 6)) != 0); // ZF == 1

    uint64_t updatedVal = 0;
    REQUIRE(uc_mem_read(h.uc, guestVarAddr, &updatedVal, sizeof(updatedVal)) == UC_ERR_OK);
    REQUIRE(updatedVal == 0x12345778ULL);

    REQUIRE(detour.unHook() == true);
    REQUIRE(h.alloc->liveAllocCount() == 0);
}

TEST_CASE("Unicorn emulated x86Detour lifecycle, #215, and #217", "[Unicorn][x86Detour]") {
    SECTION("Standard prologue with internal short jump and back-reference") {
        X86Harness h;
        const uint64_t fnAddr = X86Harness::kCodeBase;
        h.writeCallbackStub(/*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX86, fnAddr, [](asmjit::x86::Assembler& a) {
            auto loopLbl = a.newLabel();
            auto exitLbl = a.newLabel();
            a.xor_(asmjit::x86::eax, asmjit::x86::eax);
            a.bind(loopLbl);
            a.cmp(asmjit::x86::eax, 4);
            a.je(exitLbl);
            a.inc(asmjit::x86::eax);
            a.jmp(loopLbl);
            a.bind(exitLbl);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto base = h.run(fnAddr);
        REQUIRE(base.eax == 4);
        REQUIRE(base.hitCount == 0);

        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);
        REQUIRE(tramp < 0x100000000ULL);
        REQUIRE(h.alloc->liveAllocCount() == 1);
        REQUIRE(h.mem->wasProtectedWith(tramp, PLH::ProtFlag::X));

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.eax == 5);
        REQUIRE(hooked.trace.visited(X86Harness::kCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        REQUIRE(detour.reHook() == true);
        auto rehooked = h.run(fnAddr, tramp);
        REQUIRE(rehooked.hitCount == 1);
        REQUIRE(rehooked.eax == 5);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        auto unhooked = h.run(fnAddr);
        REQUIRE(unhooked.eax == 4);
    }

    SECTION("Issue #215: call to routine returning ESP") {
        X86Harness h;
        const uint64_t returnEspAddr = X86Harness::kCodeBase + 0x400;
        const uint64_t fnAddr = X86Harness::kCodeBase;
        h.writeCallbackStub(/*addReturnDelta=*/0);

        // returnESP: mov eax, [esp]; ret
        const uint8_t returnEspBytes[] = {0x8B, 0x04, 0x24, 0xC3};
        REQUIRE(uc_mem_write(h.uc, returnEspAddr, returnEspBytes, sizeof(returnEspBytes)) == UC_ERR_OK);

        auto fnBytes = assembleAt(asmjit::Arch::kX86, fnAddr, [returnEspAddr](asmjit::x86::Assembler& a) {
            a.call(returnEspAddr);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto base = h.run(fnAddr);
        REQUIRE(base.eax == static_cast<uint32_t>(fnAddr + 5));

        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);
#ifdef PLH_DIAGNOSTICS
        REQUIRE(detour.hasDiagnostic(PLH::Diagnostic::FixedCallToRoutineReadingSP));
#endif

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.eax == static_cast<uint32_t>(fnAddr + 5));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("Issue #217: inline call to read ESP") {
        X86Harness h;
        const uint64_t fnAddr = X86Harness::kCodeBase;
        h.writeCallbackStub(/*addReturnDelta=*/0);

        // call $+5 (E8 00 00 00 00); pop eax (58); ret (C3)
        const uint8_t inlineBytes[] = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3};
        REQUIRE(uc_mem_write(h.uc, fnAddr, inlineBytes, sizeof(inlineBytes)) == UC_ERR_OK);

        auto base = h.run(fnAddr);
        REQUIRE(base.eax == static_cast<uint32_t>(fnAddr + 5));

        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);
#ifdef PLH_DIAGNOSTICS
        REQUIRE(detour.hasDiagnostic(PLH::Diagnostic::FixedInlineCallToReadSP));
#endif

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.eax == static_cast<uint32_t>(fnAddr + 5));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("followJmp resolves indirect absolute jump target via Instruction::getDestination(accessor)") {
        X86Harness h;
        const uint32_t thunkAddr = static_cast<uint32_t>(X86Harness::kCodeBase);
        const uint32_t iatSlotAddr = static_cast<uint32_t>(X86Harness::kDataBase + 0x100);
        const uint32_t bodyAddr = static_cast<uint32_t>(X86Harness::kCodeBase + 0x500);
        h.writeCallbackStub(/*addReturnDelta=*/7);

        REQUIRE(uc_mem_write(h.uc, iatSlotAddr, &bodyAddr, sizeof(bodyAddr)) == UC_ERR_OK);

        // ff 25 <imm32>: jmp dword ptr [iatSlotAddr]
        std::vector<uint8_t> thunkBytes = {0xFF, 0x25, 0, 0, 0, 0};
        std::memcpy(&thunkBytes[2], &iatSlotAddr, sizeof(iatSlotAddr));
        REQUIRE(uc_mem_write(h.uc, thunkAddr, thunkBytes.data(), thunkBytes.size()) == UC_ERR_OK);

        auto bodyBytes = assembleAt(asmjit::Arch::kX86, bodyAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::eax, 40);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, bodyAddr, bodyBytes.data(), bodyBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x86Detour detour(thunkAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);

        auto res = h.run(thunkAddr, tramp);
        REQUIRE(res.hitCount == 1);
        REQUIRE(res.eax == 47);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("setMemAccessor and setAllocator are rejected while hooked") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub();

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x42);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        REQUIRE(detour.setMemAccessor(h.mem) == true);
        REQUIRE(detour.setAllocator(h.alloc) == true);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto otherMem = std::make_shared<UnicornMemAccessor>(h.uc);
        auto otherAlloc = std::make_shared<UnicornDetourAllocator>(h.uc, 0x280000000ULL);
        REQUIRE(detour.setMemAccessor(otherMem) == false);
        REQUIRE(detour.setAllocator(otherAlloc) == false);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(detour.setMemAccessor(otherMem) == true);
        REQUIRE(detour.setAllocator(otherAlloc) == true);
    }
}

TEST_CASE("Unicorn emulated DetourAllocator failure and cleanup behavior", "[Unicorn][DetourAllocator]") {
    SECTION("x64Detour returns false cleanly on VALLOC2 holder failure without fallback") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub();

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x42);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        h.alloc->failAtAllocation(1);
        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == false);
        REQUIRE(h.alloc->liveAllocCount() == 0);

        std::vector<uint8_t> current(fnBytes.size());
        REQUIRE(uc_mem_read(h.uc, fnAddr, current.data(), current.size()) == UC_ERR_OK);
        REQUIRE(current == fnBytes);
    }

    SECTION("x64Detour frees partial allocations when translation allocation fails") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub();

        // INPLACE requires >= 23 prologue bytes, pulling multiple RIP-relative instructions into prologue.
        // Alloc order: (1) trampoline succeeds, (2) stub #1 succeeds, (3) stub #2 fails.
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.cmp(asmjit::x86::qword_ptr(asmjit::x86::rip, -11), 0x12345678);
            a.cmp(asmjit::x86::qword_ptr(asmjit::x86::rip, -22), 0x87654321);
            a.cmp(asmjit::x86::qword_ptr(asmjit::x86::rip, -33), 0x11223344);
            a.mov(asmjit::x86::rax, 0x1337);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        h.alloc->failAtAllocation(3);
        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);
        REQUIRE(detour.hook() == false);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
    }

    SECTION("x86Detour returns false cleanly when trampoline allocation fails") {
        X86Harness h;
        const uint64_t fnAddr = X86Harness::kCodeBase;
        h.writeCallbackStub();

        auto fnBytes = assembleAt(asmjit::Arch::kX86, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::eax, 99);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        h.alloc->failAtAllocation(1);
        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == false);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("setMemAccessor and setAllocator are rejected while hooked") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase;
        h.writeCallbackStub();

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x42);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        REQUIRE(detour.setMemAccessor(h.mem) == true);
        REQUIRE(detour.setAllocator(h.alloc) == true);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto otherMem = std::make_shared<UnicornMemAccessor>(h.uc);
        auto otherAlloc = std::make_shared<UnicornDetourAllocator>(h.uc, 0x280000000ULL);
        REQUIRE(detour.setMemAccessor(otherMem) == false);
        REQUIRE(detour.setAllocator(otherAlloc) == false);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(detour.setMemAccessor(otherMem) == true);
        REQUIRE(detour.setAllocator(otherAlloc) == true);
    }
}
