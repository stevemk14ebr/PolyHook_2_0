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
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_supportsBounded;
    }

    void setSupportsBounded(bool enabled) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_supportsBounded = enabled;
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
    bool m_supportsBounded = true;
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

TEST_CASE("Unicorn emulated hotpatch scheme", "[Unicorn][Hotpatch]") {
    auto readBytes = [](uc_engine* uc, uint64_t addr, size_t size) {
        std::vector<uint8_t> bytes(size);
        REQUIRE(uc_mem_read(uc, addr, bytes.data(), size) == UC_ERR_OK);
        return bytes;
    };

    SECTION("x64Detour Microsoft /hotpatch layout, reHook, and unHook") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto tail = assembleAt(asmjit::Arch::kX64, fnAddr + 2, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x1234);
            a.ret();
        });
        std::vector<uint8_t> fnBytes = {0x66, 0x90}; // 2-byte nop hotpatch prologue
        fnBytes.insert(fnBytes.end(), tail.begin(), tail.end());
        std::vector<uint8_t> padding(5, 0xCC);

        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto baseline = h.run(fnAddr);
        REQUIRE(baseline.rax == 0x1234);
        REQUIRE(baseline.hitCount == 0);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);
        REQUIRE(tramp != 0);
        REQUIRE(h.alloc->liveAllocCount() == 1); // trampoline only, callback is in rel32 range

        auto slotBytes = readBytes(h.uc, slotAddr, 5);
        REQUIRE(slotBytes[0] == 0xE9);
        int32_t slotDisp = 0;
        std::memcpy(&slotDisp, &slotBytes[1], sizeof(slotDisp));
        REQUIRE(static_cast<uint64_t>(static_cast<int64_t>(slotAddr + 5) + slotDisp) == X64Harness::kCallbackAddr);

        auto entryBytes = readBytes(h.uc, fnAddr, 2);
        REQUIRE(entryBytes[0] == 0xEB);
        REQUIRE(entryBytes[1] == 0xF9);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x1235);
        REQUIRE(hooked.trace.visited(X64Harness::kCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        // Simulate a third party restoring the original bytes, then reHook.
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
        REQUIRE(detour.reHook() == true);
        REQUIRE(readBytes(h.uc, slotAddr, 5) == slotBytes);
        REQUIRE(readBytes(h.uc, fnAddr, 2) == entryBytes);
        auto rehooked = h.run(fnAddr, tramp);
        REQUIRE(rehooked.hitCount == 1);
        REQUIRE(rehooked.rax == 0x1235);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);

        auto afterUnhook = h.run(fnAddr);
        REQUIRE(afterUnhook.rax == 0x1234);
        REQUIRE(afterUnhook.hitCount == 0);

        // Re-installing the hook on the same Detour instance after unHook succeeds cleanly.
        tramp = 0;
        REQUIRE(detour.hook() == true);
        REQUIRE(h.run(fnAddr, tramp).rax == 0x1235);
        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
    }

    SECTION("x64Detour tiny function falls back to hotpatch using forward padding") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x300;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/0);

        // Non-padding bytes before the function force the forward-padding slot.
        const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
        const std::vector<uint8_t> fnBytes = {0xF3, 0xC3}; // rep ret
        const std::vector<uint8_t> padding(8, 0xCC);
        REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr + 2, padding.data(), padding.size()) == UC_ERR_OK);

        auto baseline = h.run(fnAddr);
        REQUIRE(baseline.hitCount == 0);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2 | PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true); // normal scheme too small, hotpatch fallback succeeds

        auto entryBytes = readBytes(h.uc, fnAddr, 2);
        REQUIRE(entryBytes[0] == 0xEB);
        REQUIRE(entryBytes[1] == 0x00);
        REQUIRE(readBytes(h.uc, fnAddr + 2, 1)[0] == 0xE9);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.trace.visited(X64Harness::kCallbackAddr));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr - 5, 5) == before);
        REQUIRE(readBytes(h.uc, fnAddr, 2) == fnBytes);
        REQUIRE(readBytes(h.uc, fnAddr + 2, padding.size()) == padding);
        REQUIRE(h.run(fnAddr).hitCount == 0);
    }

    SECTION("x64Detour /FUNCTIONPADMIN 6-byte slot uses FF 25 rel32 and 8-byte holder for far callback") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 6;
        const uint64_t farCallbackAddr = 0x340008000ULL;
        REQUIRE(uc_mem_map(h.uc, farCallbackAddr, X64Harness::kDataSize, UC_PROT_ALL) == UC_ERR_OK);
        h.writeCallbackStub(farCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, 0x1111);
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, farCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 2); // trampoline + 8-byte holder

        REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0xF8}); // jmp $-6
        auto slotBytes = readBytes(h.uc, slotAddr, 6);
        REQUIRE(slotBytes[0] == 0xFF);
        REQUIRE(slotBytes[1] == 0x25);
        int32_t holderDisp = 0;
        std::memcpy(&holderDisp, &slotBytes[2], sizeof(holderDisp));
        const uint64_t holderAddr = static_cast<uint64_t>(static_cast<int64_t>(slotAddr + 6) + holderDisp);
        uint64_t holderTarget = 0;
        REQUIRE(uc_mem_read(h.uc, holderAddr, &holderTarget, sizeof(holderTarget)) == UC_ERR_OK);
        REQUIRE(holderTarget == farCallbackAddr);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x1112);
        REQUIRE(hooked.trace.visited(farCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        // Verify reHook restores the 6-byte FF 25 slot and 2-byte EB F8 entry.
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
        REQUIRE(detour.reHook() == true);
        REQUIRE(readBytes(h.uc, slotAddr, 6) == slotBytes);
        REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0xF8});
        REQUIRE(h.run(fnAddr, tramp).rax == 0x1112);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, slotAddr, 6) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        REQUIRE(h.run(fnAddr).rax == 0x1111);
    }

    SECTION("x64Detour hotpatch far callback uses near stub when only 5 bytes of padding exist") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        const uint64_t farCallbackAddr = 0x340008000ULL;
        REQUIRE(uc_mem_map(h.uc, farCallbackAddr, X64Harness::kDataSize, UC_PROT_ALL) == UC_ERR_OK);
        h.writeCallbackStub(farCallbackAddr, /*addReturnDelta=*/1);

        auto tail = assembleAt(asmjit::Arch::kX64, fnAddr + 2, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x1111);
            a.ret();
        });
        std::vector<uint8_t> fnBytes = {0x66, 0x90};
        fnBytes.insert(fnBytes.end(), tail.begin(), tail.end());
        const uint8_t prevFuncRet = 0xC3;
        std::vector<uint8_t> padding(5, 0xCC);
        REQUIRE(uc_mem_write(h.uc, fnAddr - 6, &prevFuncRet, 1) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, farCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);
        REQUIRE(h.alloc->liveAllocCount() >= 2); // trampoline + near callback stub

        auto slotBytes = readBytes(h.uc, slotAddr, 5);
        REQUIRE(slotBytes[0] == 0xE9);
        int32_t slotDisp = 0;
        std::memcpy(&slotDisp, &slotBytes[1], sizeof(slotDisp));
        const uint64_t stubAddr = static_cast<uint64_t>(static_cast<int64_t>(slotAddr + 5) + slotDisp);
        REQUIRE(stubAddr != farCallbackAddr);
        REQUIRE(static_cast<int64_t>(stubAddr - (slotAddr + 5)) >= std::numeric_limits<int32_t>::min());
        REQUIRE(static_cast<int64_t>(stubAddr - (slotAddr + 5)) <= std::numeric_limits<int32_t>::max());

        auto stubBytes = readBytes(h.uc, stubAddr, 14);
        const std::vector<uint8_t> expectedJmp = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
        REQUIRE(std::equal(expectedJmp.begin(), expectedJmp.end(), stubBytes.begin()));
        uint64_t holderTarget = 0;
        std::memcpy(&holderTarget, &stubBytes[6], sizeof(holderTarget));
        REQUIRE(holderTarget == farCallbackAddr);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x1112);
        REQUIRE(hooked.trace.visited(farCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        REQUIRE(h.run(fnAddr).rax == 0x1111);
    }

    SECTION("x64Detour hotpatch cleans up when near stub allocation fails") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        const uint64_t farCallbackAddr = 0x340008000ULL;
        REQUIRE(uc_mem_map(h.uc, farCallbackAddr, X64Harness::kDataSize, UC_PROT_ALL) == UC_ERR_OK);
        h.writeCallbackStub(farCallbackAddr, /*addReturnDelta=*/1);

        auto tail = assembleAt(asmjit::Arch::kX64, fnAddr + 2, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x1111);
            a.ret();
        });
        std::vector<uint8_t> fnBytes = {0x66, 0x90};
        fnBytes.insert(fnBytes.end(), tail.begin(), tail.end());
        std::vector<uint8_t> padding(5, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        h.alloc->failAtAllocation(2); // 1=trampoline succeeds, 2=near stub fails
        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, farCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == false);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        REQUIRE(tramp == 0);
    }

    SECTION("x64Detour hotpatch supports real >2-byte /hotpatch prologues and multi-byte NOP padding") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // Real MSVC x64 /hotpatch style: 4-byte first instruction (`sub rsp, 0x28`), 5-byte NOP padding before entry.
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, 0x5555);
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        REQUIRE(fnBytes.size() >= 4);
        const std::vector<uint8_t> padding = {0x0F, 0x1F, 0x44, 0x00, 0x00}; // 5-byte NOP
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).rax == 0x5555);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true);

        // Only the first 2 bytes of the 4-byte `sub rsp, 0x28` are overwritten.
        REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0xF9});
        REQUIRE(readBytes(h.uc, fnAddr + 2, 2) == std::vector<uint8_t>(fnBytes.begin() + 2, fnBytes.begin() + 4));

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x5556);
        REQUIRE(hooked.trace.visited(X64Harness::kCallbackAddr));
        REQUIRE(hooked.trace.visited(tramp));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        REQUIRE(h.run(fnAddr).rax == 0x5555);
    }

    SECTION("x64Detour hotpatch translates RIP-relative first instruction cleanly") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        const uint64_t dataAddr = X64Harness::kCodeBase + 0x800;
        const uint64_t dataVal = 0xCAFEBABEULL;
        REQUIRE(uc_mem_write(h.uc, dataAddr, &dataVal, sizeof(dataVal)) == UC_ERR_OK);
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // 7-byte RIP-relative load as first instruction; trampoline lives >2GB away so translation is required.
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, asmjit::x86::qword_ptr(asmjit::x86::rip, static_cast<int32_t>(dataAddr - (fnAddr + 7))));
            a.ret();
        });
        const std::vector<uint8_t> padding(5, 0x90);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).rax == dataVal);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true);

        REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0xF9});
        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == dataVal + 1);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        REQUIRE(h.run(fnAddr).rax == dataVal);
    }

    SECTION("x64Detour hotpatch handles 1-byte ret and tiny straight-line functions safely") {
        X64Harness h;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // Case 1: 1-byte `ret` followed by 6 bytes of INT3 padding (no pre-padding) succeeds via forward slot.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x200;
            const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
            const std::vector<uint8_t> fnAndPad = {0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC};
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnAndPad.data(), fnAndPad.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            REQUIRE(detour.hook() == true);
            REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0x00});
            REQUIRE(readBytes(h.uc, fnAddr + 2, 1)[0] == 0xE9);

            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnAndPad.size()) == fnAndPad);
        }

        // Case 2: 1-byte `ret` immediately followed by next function's `push rbp` (no trailing pad)
        // must NOT overwrite the next function, even when 5 bytes of pre-padding exist.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x300;
            const std::vector<uint8_t> padding(5, 0xCC);
            const std::vector<uint8_t> adjacent = {0xC3, 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3};
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, padding.data(), padding.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, adjacent.data(), adjacent.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
            REQUIRE(detour.hook() == false);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr - 5, 5) == padding);
            REQUIRE(readBytes(h.uc, fnAddr, adjacent.size()) == adjacent);
        }

        // Case 3: `rep ret` followed by an 8-byte alignment NOP (`0F 1F 84 00 00 00 00 00`) hooks via forward slot.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x380;
            const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
            const std::vector<uint8_t> fnBytes = {0xF3, 0xC3};
            const std::vector<uint8_t> nop8 = {0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00};
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr + 2, nop8.data(), nop8.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
            REQUIRE(detour.hook() == true);
            REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0x00});
            REQUIRE(readBytes(h.uc, fnAddr + 2, 1)[0] == 0xE9);

            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
            REQUIRE(readBytes(h.uc, fnAddr + 2, nop8.size()) == nop8);
        }

        // Case 4: 3-byte `xor eax, eax; ret` followed by forward padding hooks via fallback.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x400;
            const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
            const std::vector<uint8_t> fnBytes = {0x31, 0xC0, 0xC3};
            const std::vector<uint8_t> afterPad(5, 0xCC);
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr + 3, afterPad.data(), afterPad.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            REQUIRE(detour.hook() == true);
            REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0x01});
            REQUIRE(readBytes(h.uc, fnAddr + 2, 1)[0] == 0xC3);
            REQUIRE(readBytes(h.uc, fnAddr + 3, 1)[0] == 0xE9);

            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 1); // xor eax,eax -> 0, callback adds +1

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
            REQUIRE(readBytes(h.uc, fnAddr + 3, afterPad.size()) == afterPad);
        }

        // Case 5: 3-byte MSVC `/hotpatch` `ret 0` (`C2 00 00`) followed by forward padding.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x480;
            const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
            const std::vector<uint8_t> fnBytes = {0xC2, 0x00, 0x00};
            const std::vector<uint8_t> afterPad(5, 0xCC);
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr + 3, afterPad.data(), afterPad.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            REQUIRE(detour.hook() == true);
            REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0x01});
            REQUIRE(readBytes(h.uc, fnAddr + 3, 1)[0] == 0xE9);

            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
            REQUIRE(readBytes(h.uc, fnAddr + 3, afterPad.size()) == afterPad);
        }
    }

    SECTION("x64Detour hotpatch relocates self-loop targeting fnAddress without re-entering hook") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto loop = a.newLabel();
            a.bind(loop);
            a.add(asmjit::x86::rcx, 1);
            a.cmp(asmjit::x86::rcx, 3);
            a.jl(loop);
            a.mov(asmjit::x86::rax, asmjit::x86::rcx);
            a.ret();
        });
        const std::vector<uint8_t> padding(5, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t rcxInit = 0;
        REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxInit) == UC_ERR_OK);
        auto baseline = h.run(fnAddr);
        REQUIRE(baseline.rax == 3);
        REQUIRE(baseline.hitCount == 0);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true);

        REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxInit) == UC_ERR_OK);
        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1); // loop iterations stay in trampoline, never re-enter hook
        REQUIRE(hooked.rax == 4);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x64Detour hotpatch follows entry jmp thunk and auto-unhooks on destruction") {
        X64Harness h;
        const uint64_t thunkAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t targetAddr = X64Harness::kCodeBase + 0x200;
        const uint64_t slotAddr = targetAddr - 6;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto thunkBytes = assembleAt(asmjit::Arch::kX64, thunkAddr, [&](asmjit::x86::Assembler& a) {
            a.jmp(targetAddr);
        });
        auto targetBytes = assembleAt(asmjit::Arch::kX64, targetAddr, [](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, 0x4242);
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, thunkAddr, thunkBytes.data(), thunkBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, targetAddr, targetBytes.data(), targetBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(thunkAddr).rax == 0x4242);

        {
            uint64_t tramp = 0;
            PLH::x64Detour detour(thunkAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
            REQUIRE(detour.hook() == true);

            // Thunk is untouched; resolved target is hotpatched.
            REQUIRE(readBytes(h.uc, thunkAddr, thunkBytes.size()) == thunkBytes);
            REQUIRE(readBytes(h.uc, targetAddr, 2) == std::vector<uint8_t>{0xEB, 0xF9});

            auto hooked = h.run(thunkAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 0x4243);
        }

        // Destructor restored target entry + padding and freed all allocations.
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, thunkAddr, thunkBytes.size()) == thunkBytes);
        REQUIRE(readBytes(h.uc, slotAddr, 6) == padding);
        REQUIRE(readBytes(h.uc, targetAddr, targetBytes.size()) == targetBytes);
        REQUIRE(h.run(thunkAddr).rax == 0x4242);
    }

    SECTION("x64Detour hotpatch fails fast on unbounded allocator with far callback and falls back to INPLACE") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 6;
        const uint64_t farCallbackAddr = 0x340008000ULL;
        REQUIRE(uc_mem_map(h.uc, farCallbackAddr, X64Harness::kDataSize, UC_PROT_ALL) == UC_ERR_OK);
        h.writeCallbackStub(farCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, 0x1111);
            for (int i = 0; i < 10; ++i) {
                a.nop();
            }
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
        h.alloc->setSupportsBounded(false);

        // MSVC_HOTPATCH-only rejects before allocating a trampoline.
        {
            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, farCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
            REQUIRE(detour.hook() == false);
            REQUIRE(h.alloc->totalAllocCount() == 0);
            REQUIRE(readBytes(h.uc, slotAddr, 6) == padding);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }

        // MSVC_HOTPATCH | INPLACE falls back cleanly to INPLACE.
        {
            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, farCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH | PLH::x64Detour::detour_scheme_t::INPLACE);
            REQUIRE(detour.hook() == true);

            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 0x1112);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }
    }

    SECTION("x64Detour MSVC_HOTPATCH rejects unsafe entries and respects scheme bitmask") {
        X64Harness h;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // 1-byte non-terminating first instruction (`push rbp; mov rbp, rsp`) must not be split by hotpatch.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
            const std::vector<uint8_t> padding(5, 0xCC);
            auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
                a.push(asmjit::x86::rbp);
                a.mov(asmjit::x86::rbp, asmjit::x86::rsp);
                a.mov(asmjit::x86::rax, 0x77);
                a.pop(asmjit::x86::rbp);
                a.ret();
            });
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, padding.data(), padding.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
            REQUIRE(detour.hook() == false);
            REQUIRE(readBytes(h.uc, fnAddr - 5, 5) == padding);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }

        // Mid-function alignment NOPs after an early return reachable past a branch must NOT be used as forward slot.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x200;
            const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
            auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
                auto cont = a.newLabel();
                a.test(asmjit::x86::rcx, asmjit::x86::rcx);
                a.jnz(cont);
                a.ret();
                a.nop();
                a.nop();
                a.nop();
                a.nop();
                a.nop();
                a.bind(cont);
                a.mov(asmjit::x86::rax, 1);
                a.ret();
            });
            REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
            REQUIRE(detour.hook() == false);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }

        // Disabling MSVC_HOTPATCH bit prevents hotpatch fallback on tiny functions.
        {
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x300;
            const std::vector<uint8_t> fnBytes = {0xF3, 0xC3};
            const std::vector<uint8_t> pad(8, 0xCC);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr + 2, pad.data(), pad.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
            REQUIRE(detour.hook() == false);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }
    }

    SECTION("x64Detour hotpatch falls back to normal scheme when function is not hotpatchable") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x2222);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2 | PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true);
        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x2223);
        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x86Detour Microsoft /hotpatch layout, reHook, and unHook") {
        X86Harness h;
        const uint64_t fnAddr = X86Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 5;
        h.writeCallbackStub(/*addReturnDelta=*/1);

        auto tail = assembleAt(asmjit::Arch::kX86, fnAddr + 2, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::eax, 0x1234);
            a.ret();
        });
        std::vector<uint8_t> fnBytes = {0x8B, 0xFF}; // mov edi, edi hotpatch prologue
        fnBytes.insert(fnBytes.end(), tail.begin(), tail.end());
        std::vector<uint8_t> padding(5, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).eax == 0x1234);

        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 1);

        auto slotBytes = readBytes(h.uc, slotAddr, 5);
        REQUIRE(slotBytes[0] == 0xE9);
        int32_t slotDisp = 0;
        std::memcpy(&slotDisp, &slotBytes[1], sizeof(slotDisp));
        REQUIRE(static_cast<uint32_t>(slotAddr + 5 + slotDisp) == X86Harness::kCallbackAddr);
        auto entryBytes = readBytes(h.uc, fnAddr, 2);
        REQUIRE(entryBytes == std::vector<uint8_t>{0xEB, 0xF9});

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.eax == 0x1235);

        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
        REQUIRE(detour.reHook() == true);
        REQUIRE(readBytes(h.uc, slotAddr, 5) == slotBytes);
        REQUIRE(readBytes(h.uc, fnAddr, 2) == entryBytes);
        REQUIRE(h.run(fnAddr, tramp).hitCount == 1);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, slotAddr, 5) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        auto afterUnhook = h.run(fnAddr);
        REQUIRE(afterUnhook.eax == 0x1234);
        REQUIRE(afterUnhook.hitCount == 0);
    }

    SECTION("x86Detour tiny function falls back to hotpatch using forward padding") {
        X86Harness h;
        const uint64_t fnAddr = X86Harness::kCodeBase + 0x300;
        h.writeCallbackStub(/*addReturnDelta=*/0);

        const std::vector<uint8_t> before = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
        const std::vector<uint8_t> fnBytes = {0xF3, 0xC3}; // rep ret
        const std::vector<uint8_t> padding(8, 0xCC);
        REQUIRE(uc_mem_write(h.uc, fnAddr - 5, before.data(), before.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr + 2, padding.data(), padding.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).hitCount == 0);

        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        REQUIRE(detour.hook() == true); // normal 5-byte detour impossible, hotpatch fallback succeeds

        REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0x00});
        REQUIRE(readBytes(h.uc, fnAddr + 2, 1)[0] == 0xE9);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.trace.visited(X86Harness::kCallbackAddr));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr - 5, 5) == before);
        REQUIRE(readBytes(h.uc, fnAddr, 2) == fnBytes);
        REQUIRE(readBytes(h.uc, fnAddr + 2, padding.size()) == padding);
        REQUIRE(h.run(fnAddr).hitCount == 0);

        // Disabling MSVC_HOTPATCH bit on x86Detour prevents hotpatch fallback on tiny functions.
        PLH::x86Detour inlineOnly(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(inlineOnly);
        inlineOnly.setDetourScheme(PLH::x86Detour::detour_scheme_t::INLINE);
        REQUIRE(inlineOnly.getDetourScheme() == PLH::x86Detour::detour_scheme_t::INLINE);
        REQUIRE(inlineOnly.hook() == false);
        REQUIRE(readBytes(h.uc, fnAddr, 2) == fnBytes);

        // MSVC_HOTPATCH-only on x86Detour rejects non-hotpatchable 1-byte `push ebp` entry.
        const uint64_t normalFn = X86Harness::kCodeBase + 0x400;
        auto normalBytes = assembleAt(asmjit::Arch::kX86, normalFn, [](asmjit::x86::Assembler& a) {
            a.push(asmjit::x86::ebp);
            a.mov(asmjit::x86::ebp, asmjit::x86::esp);
            a.mov(asmjit::x86::eax, 7);
            a.pop(asmjit::x86::ebp);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, normalFn - 5, padding.data(), 5) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, normalFn, normalBytes.data(), normalBytes.size()) == UC_ERR_OK);

        PLH::x86Detour hotpatchOnly(normalFn, X86Harness::kCallbackAddr, &tramp);
        h.attach(hotpatchOnly);
        hotpatchOnly.setDetourScheme(PLH::x86Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(hotpatchOnly.hook() == false);
        REQUIRE(readBytes(h.uc, normalFn, normalBytes.size()) == normalBytes);
    }

    SECTION("DefaultDetourAllocator supports 8- and 16-byte bounded allocations for hotpatch slots") {
        PLH::DefaultDetourAllocator alloc;
        if (!alloc.supportsBoundedAllocation()) {
            return;
        }

        const uint64_t anchor = reinterpret_cast<uint64_t>(&PLH::boundedAllocSupported);
        REQUIRE(!alloc.allocate(32, 8, anchor, 0x7ff80000ULL).has_value());

        auto holder = alloc.allocate(8, 8, anchor, 0x7ff80000ULL);
        if (!holder) {
            return;
        }
        REQUIRE((*holder & 7ULL) == 0);

        auto stub = alloc.allocate(16, 8, anchor, 0x7ff80000ULL);
        REQUIRE(stub.has_value());
        REQUIRE((*stub & 7ULL) == 0);

        alloc.free(*stub, 16);
        alloc.free(*holder, 8);
    }
}

TEST_CASE("Unicorn emulated detour prologue edge cases", "[Unicorn][EdgeCases]") {
    auto readBytes = [](uc_engine* uc, uint64_t addr, size_t size) {
        std::vector<uint8_t> bytes(size);
        REQUIRE(uc_mem_read(uc, addr, bytes.data(), size) == UC_ERR_OK);
        return bytes;
    };

    SECTION("x64Detour resolves 2-level WinAPI indirection (E9 -> FF 25 [rip+disp32] -> impl)") {
        X64Harness h;
        const uint64_t stubAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t iatThunkAddr = X64Harness::kCodeBase + 0x200;
        const uint64_t implAddr = X64Harness::kCodeBase + 0x300;
        const uint64_t iatSlotAddr = X64Harness::kDataBase + 0x100;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        REQUIRE(uc_mem_write(h.uc, iatSlotAddr, &implAddr, sizeof(implAddr)) == UC_ERR_OK);

        auto stubBytes = assembleAt(asmjit::Arch::kX64, stubAddr, [&](asmjit::x86::Assembler& a) {
            a.jmp(iatThunkAddr);
        });
        auto iatThunkBytes = assembleAt(asmjit::Arch::kX64, iatThunkAddr, [&](asmjit::x86::Assembler& a) {
            const int32_t disp = static_cast<int32_t>(iatSlotAddr - (iatThunkAddr + 6));
            a.jmp(asmjit::x86::qword_ptr(asmjit::x86::rip, disp));
        });
        auto implBytes = assembleAt(asmjit::Arch::kX64, implAddr, [](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, 0xBEEF);
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, stubAddr, stubBytes.data(), stubBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, iatThunkAddr, iatThunkBytes.data(), iatThunkBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, implAddr - 6, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, implAddr, implBytes.data(), implBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(stubAddr).rax == 0xBEEF);

        for (auto scheme : { PLH::x64Detour::detour_scheme_t::VALLOC2, PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH }) {
            uint64_t tramp = 0;
            PLH::x64Detour detour(stubAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(scheme);
            REQUIRE(detour.hook() == true);

            // Both indirection hops remain untouched; the resolved implementation is hooked.
            REQUIRE(readBytes(h.uc, stubAddr, stubBytes.size()) == stubBytes);
            REQUIRE(readBytes(h.uc, iatThunkAddr, iatThunkBytes.size()) == iatThunkBytes);

            auto hooked = h.run(stubAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 0xBEF0);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, implAddr - 6, 6) == padding);
            REQUIRE(readBytes(h.uc, implAddr, implBytes.size()) == implBytes);
        }
    }

    SECTION("x64Detour relocates early call rel32 in prologue across >2GB via jump table") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t calleeAddr = X64Harness::kCodeBase + 0x400;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto calleeBytes = assembleAt(asmjit::Arch::kX64, calleeAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x3333);
            a.ret();
        });
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.call(calleeAddr);
            a.add(asmjit::x86::rax, 0x10);
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, calleeAddr, calleeBytes.data(), calleeBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).rax == 0x3343);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x3344);
        REQUIRE(hooked.trace.visited(calleeAddr));
        REQUIRE(hooked.trace.visited(tramp));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x64Detour external short jcc leaving prologue executes both taken and not-taken paths") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto taken = a.newLabel();
            a.test(asmjit::x86::rcx, asmjit::x86::rcx); // 3B
            a.je(taken);                                // 2B (inside overwritten prologue, targets outside)
            a.mov(asmjit::x86::rax, 0x100);
            for (int i = 0; i < 8; ++i) {
                a.nop();
            }
            a.ret();
            a.bind(taken);
            a.mov(asmjit::x86::rax, 0x200);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto runWithRcx = [&](uint64_t rcxVal, uint64_t trampVal) {
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxVal) == UC_ERR_OK);
            return h.run(fnAddr, trampVal);
        };

        REQUIRE(runWithRcx(1, 0).rax == 0x100);
        REQUIRE(runWithRcx(0, 0).rax == 0x200);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto notTaken = runWithRcx(1, tramp);
        REQUIRE(notTaken.hitCount == 1);
        REQUIRE(notTaken.rax == 0x101);

        auto taken = runWithRcx(0, tramp);
        REQUIRE(taken.hitCount == 1);
        REQUIRE(taken.rax == 0x201);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x86Detour external short jcc leaving prologue executes both taken and not-taken paths") {
        X86Harness h;
        const uint64_t fnAddr = X86Harness::kCodeBase + 0x100;
        h.writeCallbackStub(/*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX86, fnAddr, [](asmjit::x86::Assembler& a) {
            auto taken = a.newLabel();
            a.test(asmjit::x86::ecx, asmjit::x86::ecx); // 2B
            a.je(taken);                                // 2B (inside overwritten prologue, targets outside)
            a.mov(asmjit::x86::eax, 0x100);
            for (int i = 0; i < 8; ++i) {
                a.nop();
            }
            a.ret();
            a.bind(taken);
            a.mov(asmjit::x86::eax, 0x200);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto runWithEcx = [&](uint32_t ecxVal, uint64_t trampVal) {
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_ECX, &ecxVal) == UC_ERR_OK);
            return h.run(fnAddr, trampVal);
        };

        REQUIRE(runWithEcx(1, 0).eax == 0x100);
        REQUIRE(runWithEcx(0, 0).eax == 0x200);

        uint64_t tramp = 0;
        PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x86Detour::detour_scheme_t::INLINE);
        REQUIRE(detour.hook() == true);

        auto notTaken = runWithEcx(1, tramp);
        REQUIRE(notTaken.hitCount == 1);
        REQUIRE(notTaken.eax == 0x101);

        auto taken = runWithEcx(0, tramp);
        REQUIRE(taken.hitCount == 1);
        REQUIRE(taken.eax == 0x201);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("Out-of-initial-prologue back-reference expands prologue on x64 and x86") {
        // x64: back-ref at offset +20 (well beyond 6-byte VALLOC2 overwrite) targets fnAddr.
        {
            X64Harness h;
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
            h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

            auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
                auto loop = a.newLabel();
                a.bind(loop);
                a.add(asmjit::x86::rcx, 1);
                for (int i = 0; i < 16; ++i) {
                    a.nop();
                }
                a.cmp(asmjit::x86::rcx, 4);
                a.jl(loop);
                a.mov(asmjit::x86::rax, asmjit::x86::rcx);
                a.ret();
            });
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

            uint64_t zero = 0;
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &zero) == UC_ERR_OK);
            REQUIRE(h.run(fnAddr).rax == 4);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
            REQUIRE(detour.hook() == true);

            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &zero) == UC_ERR_OK);
            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 5);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }

        // x86: back-ref at offset +16 (well beyond 5-byte inline overwrite) targets fnAddr.
        {
            X86Harness h;
            const uint64_t fnAddr = X86Harness::kCodeBase + 0x100;
            h.writeCallbackStub(/*addReturnDelta=*/1);

            auto fnBytes = assembleAt(asmjit::Arch::kX86, fnAddr, [](asmjit::x86::Assembler& a) {
                auto loop = a.newLabel();
                a.bind(loop);
                a.inc(asmjit::x86::ecx);
                for (int i = 0; i < 12; ++i) {
                    a.nop();
                }
                a.cmp(asmjit::x86::ecx, 4);
                a.jl(loop);
                a.mov(asmjit::x86::eax, asmjit::x86::ecx);
                a.ret();
            });
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

            uint32_t zero = 0;
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_ECX, &zero) == UC_ERR_OK);
            REQUIRE(h.run(fnAddr).eax == 4);

            uint64_t tramp = 0;
            PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x86Detour::detour_scheme_t::INLINE);
            REQUIRE(detour.hook() == true);

            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_ECX, &zero) == UC_ERR_OK);
            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.eax == 5);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }
    }

    SECTION("Segmented call fs:[0xC0] in prologue is handled cleanly on x64 and x86") {
        // Legacy WOW64 NtQueueApcThread pattern: mov eax, 0x44; call fs:[0xc0]; ret 0x14
        const std::vector<uint8_t> fsCall = { 0x64, 0xFF, 0x15, 0xC0, 0x00, 0x00, 0x00 };

        // x64: `64 FF 15 C0 00 00 00` is RIP-relative (`call qword ptr fs:[rip+0xC0]`);
        // verify it relocates cleanly to a trampoline jump-table holder carrying the original pointer.
        {
            X64Harness h;
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
            const std::vector<uint8_t> segFn = {
                0xB8, 0x44, 0x00, 0x00, 0x00,
                0x64, 0xFF, 0x15, 0xC0, 0x00, 0x00, 0x00,
                0xC2, 0x14, 0x00
            };
            const uint64_t origSlotAddr = fnAddr + 12 + 0xC0;
            const uint64_t sentinelTarget = 0x1122334455667788ULL;
            REQUIRE(uc_mem_write(h.uc, origSlotAddr, &sentinelTarget, sizeof(sentinelTarget)) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, segFn.data(), segFn.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
            REQUIRE(detour.hook() == true);
            REQUIRE(tramp != 0);

            auto relocated = readBytes(h.uc, tramp + 5, 7);
            REQUIRE(relocated[0] == 0x64);
            REQUIRE(relocated[1] == 0xFF);
            REQUIRE(relocated[2] == 0x15);
            int32_t disp = 0;
            std::memcpy(&disp, &relocated[3], sizeof(disp));
            const uint64_t holderAddr = static_cast<uint64_t>(static_cast<int64_t>(tramp + 12) + disp);
            uint64_t holderVal = 0;
            REQUIRE(uc_mem_read(h.uc, holderAddr, &holderVal, sizeof(holderVal)) == UC_ERR_OK);
            REQUIRE(holderVal == sentinelTarget);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, segFn.size()) == segFn);
        }

        // x86: `64 FF 15 C0 00 00 00` is an absolute FS-segment indirect call; when it falls inside
        // the overwritten 5-byte prologue, ZydisDisassembler must preserve it verbatim without relocating.
        {
            X86Harness h;
            const uint64_t fnAddr = X86Harness::kCodeBase + 0x100;
            const std::vector<uint8_t> segFn = {
                0x55, // push ebp (1B, forces fs: call into the 5-byte overwritten prologue)
                0x64, 0xFF, 0x15, 0xC0, 0x00, 0x00, 0x00,
                0x5D, // pop ebp
                0xC2, 0x14, 0x00
            };
            REQUIRE(uc_mem_write(h.uc, fnAddr, segFn.data(), segFn.size()) == UC_ERR_OK);

            uint64_t tramp = 0;
            PLH::x86Detour detour(fnAddr, X86Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x86Detour::detour_scheme_t::INLINE);
            REQUIRE(detour.hook() == true);
            REQUIRE(tramp != 0);

            REQUIRE(readBytes(h.uc, tramp + 1, fsCall.size()) == fsCall);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, segFn.size()) == segFn);
        }
    }

    SECTION("Complex x64 prologue combining RIP-relative load, external short jcc, call rel32, and back-ref loop") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t helperAddr = X64Harness::kCodeBase + 0x500;
        const uint64_t dataAddr = X64Harness::kDataBase + 0x200;
        const uint64_t baseConst = 0x1000ULL;
        REQUIRE(uc_mem_write(h.uc, dataAddr, &baseConst, sizeof(baseConst)) == UC_ERR_OK);
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto helperBytes = assembleAt(asmjit::Arch::kX64, helperAddr, [](asmjit::x86::Assembler& a) {
            a.add(asmjit::x86::rax, 0x10);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, helperAddr, helperBytes.data(), helperBytes.size()) == UC_ERR_OK);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
            auto loopStart = a.newLabel();
            auto fastExit = a.newLabel();

            // 1) RIP-relative load (7B, translated across >2GB)
            a.mov(asmjit::x86::rax, asmjit::x86::qword_ptr(asmjit::x86::rip, static_cast<int32_t>(dataAddr - (fnAddr + 7))));
            // 2) External short jcc leaving expanded prologue
            a.test(asmjit::x86::rcx, asmjit::x86::rcx);
            a.jz(fastExit);
            // 3) Internal back-ref loop calling helper via call rel32 (>2GB jump table)
            a.bind(loopStart);
            a.sub(asmjit::x86::rsp, 0x28);
            a.call(helperAddr);
            a.add(asmjit::x86::rsp, 0x28);
            a.dec(asmjit::x86::rcx);
            a.jnz(loopStart);
            a.ret();

            a.bind(fastExit);
            a.add(asmjit::x86::rax, 5);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto runWithRcx = [&](uint64_t rcxVal, uint64_t trampVal) {
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxVal) == UC_ERR_OK);
            return h.run(fnAddr, trampVal);
        };

        REQUIRE(runWithRcx(0, 0).rax == 0x1005);
        REQUIRE(runWithRcx(3, 0).rax == 0x1030);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto fast = runWithRcx(0, tramp);
        REQUIRE(fast.hitCount == 1);
        REQUIRE(fast.rax == 0x1006);

        auto looped = runWithRcx(3, tramp);
        REQUIRE(looped.hitCount == 1);
        REQUIRE(looped.rax == 0x1031);
        REQUIRE(looped.trace.visited(helperAddr));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x64Detour MSVC_HOTPATCH relocates leading call rel32 when setIsFollowCallOnFnAddress(false)") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 6;
        const uint64_t calleeAddr = X64Harness::kCodeBase + 0x400;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto calleeBytes = assembleAt(asmjit::Arch::kX64, calleeAddr, [](asmjit::x86::Assembler& a) {
            a.mov(asmjit::x86::rax, 0x7700);
            a.ret();
        });
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
            a.call(calleeAddr); // 5B first instruction
            a.add(asmjit::x86::rax, 0x77);
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, calleeAddr, calleeBytes.data(), calleeBytes.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).rax == 0x7777);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setIsFollowCallOnFnAddress(false);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detour.hook() == true);

        // Only bytes [0..1] of the 5-byte `call rel32` are overwritten.
        REQUIRE(readBytes(h.uc, fnAddr, 2) == std::vector<uint8_t>{0xEB, 0xF9});
        REQUIRE(readBytes(h.uc, fnAddr + 2, 3) == std::vector<uint8_t>(fnBytes.begin() + 2, fnBytes.begin() + 5));

        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x7778);
        REQUIRE(hooked.trace.visited(calleeAddr));

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, slotAddr, 6) == padding);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("Leading conditional jump (jcc at offset 0) hooks entry rather than following taken branch") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 6;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // Function starts directly with `jrcxz` (2B conditional branch at offset 0).
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto zeroPath = a.newLabel();
            a.jecxz(asmjit::x86::rcx, zeroPath);
            a.mov(asmjit::x86::rax, 0x100);
            for (int i = 0; i < 8; ++i) {
                a.nop();
            }
            a.ret();
            a.bind(zeroPath);
            a.mov(asmjit::x86::rax, 0x200);
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto runWithRcx = [&](uint64_t rcxVal, uint64_t trampVal) {
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxVal) == UC_ERR_OK);
            return h.run(fnAddr, trampVal);
        };

        REQUIRE(runWithRcx(1, 0).rax == 0x100);
        REQUIRE(runWithRcx(0, 0).rax == 0x200);

        for (auto scheme : { PLH::x64Detour::detour_scheme_t::VALLOC2, PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH }) {
            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(scheme);
            REQUIRE(detour.hook() == true);

            // Both not-taken (rcx=1) and taken (rcx=0) paths MUST hit the hook!
            auto notTaken = runWithRcx(1, tramp);
            REQUIRE(notTaken.hitCount == 1);
            REQUIRE(notTaken.rax == 0x101);

            auto taken = runWithRcx(0, tramp);
            REQUIRE(taken.hitCount == 1);
            REQUIRE(taken.rax == 0x201);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, slotAddr, 6) == padding);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }
    }

    SECTION("x64Detour relocates tail-call jmp rel32 and indirect jmp [rip+disp32] as second instruction") {
        // Case 1: `mov rax, rcx; jmp rel32` (tail call relocated across >2GB via jump table).
        {
            X64Harness h;
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
            const uint64_t tailAddr = X64Harness::kCodeBase + 0x400;
            h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

            auto tailBytes = assembleAt(asmjit::Arch::kX64, tailAddr, [](asmjit::x86::Assembler& a) {
                a.add(asmjit::x86::rax, 0x50);
                a.ret();
            });
            auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
                a.mov(asmjit::x86::rax, asmjit::x86::rcx); // 3B
                a.jmp(tailAddr);                           // 5B E9 tail call inside overwritten prologue
            });
            REQUIRE(uc_mem_write(h.uc, tailAddr, tailBytes.data(), tailBytes.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

            uint64_t arg = 0x100;
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &arg) == UC_ERR_OK);
            REQUIRE(h.run(fnAddr).rax == 0x150);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
            REQUIRE(detour.hook() == true);

            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &arg) == UC_ERR_OK);
            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 0x151);
            REQUIRE(hooked.trace.visited(tailAddr));

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }

        // Case 2: `mov rax, rcx; jmp qword ptr [rip+iat]` (indirect IAT tail call inside prologue).
        {
            X64Harness h;
            const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
            const uint64_t tailAddr = X64Harness::kCodeBase + 0x400;
            const uint64_t iatAddr = X64Harness::kDataBase + 0x100;
            h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);
            REQUIRE(uc_mem_write(h.uc, iatAddr, &tailAddr, sizeof(tailAddr)) == UC_ERR_OK);

            auto tailBytes = assembleAt(asmjit::Arch::kX64, tailAddr, [](asmjit::x86::Assembler& a) {
                a.add(asmjit::x86::rax, 0x70);
                a.ret();
            });
            auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
                a.mov(asmjit::x86::rax, asmjit::x86::rcx); // 3B
                const int32_t disp = static_cast<int32_t>(iatAddr - (fnAddr + 3 + 6));
                a.jmp(asmjit::x86::qword_ptr(asmjit::x86::rip, disp)); // 6B FF 25
            });
            REQUIRE(uc_mem_write(h.uc, tailAddr, tailBytes.data(), tailBytes.size()) == UC_ERR_OK);
            REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

            uint64_t arg = 0x200;
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &arg) == UC_ERR_OK);
            REQUIRE(h.run(fnAddr).rax == 0x270);

            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
            REQUIRE(detour.hook() == true);

            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &arg) == UC_ERR_OK);
            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 0x271);
            REQUIRE(hooked.trace.visited(tailAddr));

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }
    }

    SECTION("x64Detour relocates 6-byte jcc rel32 (0F 84) leaving prologue across >2GB") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto taken = a.newLabel();
            a.test(asmjit::x86::rcx, asmjit::x86::rcx); // 3B
            a.long_().je(taken);                        // 6B 0F 84 rel32
            a.mov(asmjit::x86::rax, 0x300);
            for (int i = 0; i < 12; ++i) {
                a.nop();
            }
            a.ret();
            a.bind(taken);
            a.mov(asmjit::x86::rax, 0x400);
            a.ret();
        });
        REQUIRE(fnBytes[3] == 0x0F);
        REQUIRE(fnBytes[4] == 0x84);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto runWithRcx = [&](uint64_t rcxVal, uint64_t trampVal) {
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxVal) == UC_ERR_OK);
            return h.run(fnAddr, trampVal);
        };

        REQUIRE(runWithRcx(1, 0).rax == 0x300);
        REQUIRE(runWithRcx(0, 0).rax == 0x400);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);
        REQUIRE(detour.hook() == true);

        auto notTaken = runWithRcx(1, tramp);
        REQUIRE(notTaken.hitCount == 1);
        REQUIRE(notTaken.rax == 0x301);

        auto taken = runWithRcx(0, tramp);
        REQUIRE(taken.hitCount == 1);
        REQUIRE(taken.rax == 0x401);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x64Detour preserves internal forward short jcc targeting inside relocated prologue") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // Entire short forward branch (`jz skip`) starts AND lands within the 23-byte INPLACE overwritten prologue.
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto skip = a.newLabel();
            a.mov(asmjit::x86::rax, 10);                // 7B
            a.test(asmjit::x86::rcx, asmjit::x86::rcx); // 3B
            a.short_().jz(skip);                        // 2B -> skips 4B add
            a.add(asmjit::x86::rax, 20);                // 4B
            a.bind(skip);
            a.add(asmjit::x86::rax, 5);                 // 4B (lands at +16, inside 23-byte INPLACE overwrite)
            for (int i = 0; i < 6; ++i) {
                a.nop();
            }
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        auto runWithRcx = [&](uint64_t rcxVal, uint64_t trampVal) {
            REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &rcxVal) == UC_ERR_OK);
            return h.run(fnAddr, trampVal);
        };

        REQUIRE(runWithRcx(0, 0).rax == 15);
        REQUIRE(runWithRcx(1, 0).rax == 35);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);
        REQUIRE(detour.hook() == true);

        auto taken = runWithRcx(0, tramp);
        REQUIRE(taken.hitCount == 1);
        REQUIRE(taken.rax == 16);

        auto notTaken = runWithRcx(1, tramp);
        REQUIRE(notTaken.hitCount == 1);
        REQUIRE(notTaken.rax == 36);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("x64Detour translates multiple RIP-relative ops (store + flags-setting cmp/je) without clobbering RFLAGS") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t storeAddr = X64Harness::kDataBase + 0x300;
        const uint64_t cmpAddr = X64Harness::kDataBase + 0x308;
        const uint32_t expectedCmp = 42;
        uint64_t initialStore = 0;
        REQUIRE(uc_mem_write(h.uc, storeAddr, &initialStore, sizeof(initialStore)) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, cmpAddr, &expectedCmp, sizeof(expectedCmp)) == UC_ERR_OK);
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // Two RIP-relative ops inside an INPLACE (14+B) prologue:
        // 1) `mov [rip+storeAddr], rcx` (7B store)
        // 2) `cmp dword ptr [rip+cmpAddr], 42` (7B flags-setting compare)
        // 3) `je matched` (reads ZF from the translated cmp!)
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [&](asmjit::x86::Assembler& a) {
            auto matched = a.newLabel();
            a.mov(asmjit::x86::qword_ptr(asmjit::x86::rip, static_cast<int32_t>(storeAddr - (fnAddr + 7))), asmjit::x86::rcx);
            a.cmp(asmjit::x86::dword_ptr(asmjit::x86::rip, static_cast<int32_t>(cmpAddr - (fnAddr + 14))), 42);
            a.je(matched);
            a.mov(asmjit::x86::rax, 0xBAD);
            a.ret();
            a.bind(matched);
            a.mov(asmjit::x86::rax, 0x600D);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        uint64_t magicVal = 0x123456789ABCDEF0ULL;
        REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &magicVal) == UC_ERR_OK);
        REQUIRE(h.run(fnAddr).rax == 0x600D);

        uint64_t stored = 0;
        REQUIRE(uc_mem_read(h.uc, storeAddr, &stored, sizeof(stored)) == UC_ERR_OK);
        REQUIRE(stored == magicVal);

        // Reset store cell before hooking.
        REQUIRE(uc_mem_write(h.uc, storeAddr, &initialStore, sizeof(initialStore)) == UC_ERR_OK);

        uint64_t tramp = 0;
        PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
        h.attach(detour);
        detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);
        REQUIRE(detour.hook() == true);

        REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &magicVal) == UC_ERR_OK);
        auto hooked = h.run(fnAddr, tramp);
        REQUIRE(hooked.hitCount == 1);
        REQUIRE(hooked.rax == 0x600E); // ZF preserved by translated cmp!

        stored = 0;
        REQUIRE(uc_mem_read(h.uc, storeAddr, &stored, sizeof(stored)) == UC_ERR_OK);
        REQUIRE(stored == magicVal); // store wrote to real storeAddr!

        // Flip cmpAddr so ZF=0 and confirm not-equal path also works.
        const uint32_t wrongCmp = 99;
        REQUIRE(uc_mem_write(h.uc, cmpAddr, &wrongCmp, sizeof(wrongCmp)) == UC_ERR_OK);
        REQUIRE(uc_reg_write(h.uc, UC_X86_REG_RCX, &magicVal) == UC_ERR_OK);
        auto mismatch = h.run(fnAddr, tramp);
        REQUIRE(mismatch.hitCount == 1);
        REQUIRE(mismatch.rax == 0xBAE);

        REQUIRE(detour.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(h.alloc->totalAllocCount() == h.alloc->totalFreeCount());
        REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
    }

    SECTION("Backward loop targeting mid-prologue (fnAddr + 3) works under VALLOC2 and MSVC_HOTPATCH") {
        X64Harness h;
        const uint64_t fnAddr = X64Harness::kCodeBase + 0x100;
        const uint64_t slotAddr = fnAddr - 6;
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        // `xor rax, rax` (3B) at fnAddr; loop targets fnAddr + 3 (mid-prologue for VALLOC2, past entry for MSVC_HOTPATCH).
        auto fnBytes = assembleAt(asmjit::Arch::kX64, fnAddr, [](asmjit::x86::Assembler& a) {
            auto loop = a.newLabel();
            a.xor_(asmjit::x86::rax, asmjit::x86::rax); // 3B
            a.bind(loop);
            a.add(asmjit::x86::rax, 1);                 // 4B at fnAddr + 3
            a.cmp(asmjit::x86::rax, 5);                 // 4B
            a.jl(loop);                                 // 2B -> targets fnAddr + 3
            a.ret();
        });
        const std::vector<uint8_t> padding(6, 0xCC);
        REQUIRE(uc_mem_write(h.uc, slotAddr, padding.data(), padding.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnAddr, fnBytes.data(), fnBytes.size()) == UC_ERR_OK);

        REQUIRE(h.run(fnAddr).rax == 5);

        for (auto scheme : { PLH::x64Detour::detour_scheme_t::VALLOC2, PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH }) {
            uint64_t tramp = 0;
            PLH::x64Detour detour(fnAddr, X64Harness::kCallbackAddr, &tramp);
            h.attach(detour);
            detour.setDetourScheme(scheme);
            REQUIRE(detour.hook() == true);

            auto hooked = h.run(fnAddr, tramp);
            REQUIRE(hooked.hitCount == 1);
            REQUIRE(hooked.rax == 6);

            REQUIRE(detour.unHook() == true);
            REQUIRE(h.alloc->liveAllocCount() == 0);
            REQUIRE(readBytes(h.uc, slotAddr, 6) == padding);
            REQUIRE(readBytes(h.uc, fnAddr, fnBytes.size()) == fnBytes);
        }
    }

    SECTION("Adjacent tiny hotpatched functions sharing an 8-byte gap do not clobber each other's slot") {
        X64Harness h;
        const uint64_t fnA = X64Harness::kCodeBase + 0x200;
        const uint64_t fnB = fnA + 8; // only 6 bytes of padding between fnA (+2..+7) and fnB (+8)
        h.writeCallbackStub(X64Harness::kCallbackAddr, /*addReturnDelta=*/1);

        const std::vector<uint8_t> beforeA = {0x55, 0x8B, 0xEC, 0x55, 0x8B};
        const std::vector<uint8_t> repRet = {0xF3, 0xC3};
        const std::vector<uint8_t> gapPad(6, 0xCC);
        auto fnBBytes = assembleAt(asmjit::Arch::kX64, fnB, [](asmjit::x86::Assembler& a) {
            a.sub(asmjit::x86::rsp, 0x28);
            a.mov(asmjit::x86::rax, 0x999);
            a.add(asmjit::x86::rsp, 0x28);
            a.ret();
        });
        REQUIRE(uc_mem_write(h.uc, fnA - 5, beforeA.data(), beforeA.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnA, repRet.data(), repRet.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnA + 2, gapPad.data(), gapPad.size()) == UC_ERR_OK);
        REQUIRE(uc_mem_write(h.uc, fnB, fnBBytes.data(), fnBBytes.size()) == UC_ERR_OK);

        // Hook fnA first: claims [fnA+2, fnA+7) as its 5-byte forward hotpatch slot.
        uint64_t trampA = 0;
        PLH::x64Detour detourA(fnA, X64Harness::kCallbackAddr, &trampA);
        h.attach(detourA);
        REQUIRE(detourA.hook() == true);
        const auto slotABytes = readBytes(h.uc, fnA + 2, 5);
        REQUIRE(slotABytes[0] == 0xE9);

        // Now hook fnB with MSVC_HOTPATCH-only: [fnB-5, fnB) overlaps fnA's live E9 slot, so MSVC_HOTPATCH must reject!
        uint64_t trampB = 0;
        PLH::x64Detour detourBHotpatchOnly(fnB, X64Harness::kCallbackAddr, &trampB);
        h.attach(detourBHotpatchOnly);
        detourBHotpatchOnly.setDetourScheme(PLH::x64Detour::detour_scheme_t::MSVC_HOTPATCH);
        REQUIRE(detourBHotpatchOnly.hook() == false);
        REQUIRE(readBytes(h.uc, fnA + 2, 5) == slotABytes); // fnA's slot untouched!

        // With RECOMMENDED, fnB falls back to VALLOC2 while fnA's hotpatch remains intact and executable.
        PLH::x64Detour detourB(fnB, X64Harness::kCallbackAddr, &trampB);
        h.attach(detourB);
        REQUIRE(detourB.hook() == true);
        REQUIRE(readBytes(h.uc, fnA + 2, 5) == slotABytes);

        REQUIRE(h.run(fnA, trampA).hitCount == 1);
        auto resB = h.run(fnB, trampB);
        REQUIRE(resB.hitCount == 1);
        REQUIRE(resB.rax == 0x99A);

        REQUIRE(detourB.unHook() == true);
        REQUIRE(detourA.unHook() == true);
        REQUIRE(h.alloc->liveAllocCount() == 0);
        REQUIRE(readBytes(h.uc, fnA, repRet.size()) == repRet);
        REQUIRE(readBytes(h.uc, fnA + 2, gapPad.size()) == gapPad);
        REQUIRE(readBytes(h.uc, fnB, fnBBytes.size()) == fnBBytes);
    }
}
