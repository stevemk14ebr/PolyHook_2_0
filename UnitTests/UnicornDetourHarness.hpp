#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <asmjit/x86.h>
#include <unicorn/unicorn.h>

#include "polyhook2/Detour/ADetour.hpp"
#include "polyhook2/MemAccessor.hpp"

namespace PLH::emu {

constexpr uint64_t kPageSize = 0x1000;
constexpr uint64_t kStatusFlagsMask = 0x000008D5ULL; // CF(0), PF(2), AF(4), ZF(6), SF(7), OF(11)

inline uint64_t alignPageDown(uint64_t addr) {
	return addr & ~(kPageSize - 1);
}

inline uint64_t alignPageUp(uint64_t size) {
	return (size + kPageSize - 1) & ~(kPageSize - 1);
}

/**
 * OS-allocated RWX memory block whose virtual addresses are guaranteed unique in the host process.
 * Used for test functions, pure-assembly callback stubs, synthetic data, and reserved code caves.
 */
class ExecMemory {
public:
	explicit ExecMemory(size_t sizeBytes = kPageSize * 2);
	~ExecMemory();

	ExecMemory(const ExecMemory&) = delete;
	ExecMemory& operator=(const ExecMemory&) = delete;

	uint8_t* data() const { return m_ptr; }
	uint64_t addr() const { return reinterpret_cast<uint64_t>(m_ptr); }
	size_t size() const { return m_size; }

	void writeBytes(size_t offset, const void* src, size_t len);
	void fill(size_t offset, uint8_t value, size_t len);

private:
	uint8_t* m_ptr = nullptr;
	size_t m_size = 0;
};

/**
 * Assemble x86 or x64 machine code directly at a target base address using AsmJit.
 */
std::vector<uint8_t> assembleAt(
	bool is64,
	uint64_t baseAddr,
	const std::function<void(asmjit::x86::Assembler&)>& emit
);

/**
 * Build a pure-machine-code callback stub at `stubAddr` that increments `*(uint64_t/uint32_t*)counterAddr`
 * without clobbering any GPR or flags, then tail-jumps to `*trampolinePtrAddr` (if `callTrampoline == true`)
 * or returns `overrideReturnVal` directly in RAX/EAX.
 */
std::vector<uint8_t> buildCallbackStub(
	bool is64,
	uint64_t stubAddr,
	uint64_t counterAddr,
	uint64_t trampolinePtrAddr,
	bool callTrampoline = true,
	uint64_t overrideReturnVal = 0
);

struct CpuSnapshot {
	std::map<int, uint64_t> regs;
	uint64_t flags = 0;
	uint64_t sp = 0;
	uint64_t pc = 0;
	uint64_t instructionCount = 0;
	bool hitTarget = false;
	bool hitCallback = false;
	bool hitTrampoline = false;
	bool stackCanariesIntact = false;
	uint64_t callbackCounter = 0;
	uc_err error = UC_ERR_OK;
	std::string errorMessage;
};

struct CpuConstraints {
	// Initial register state (any unspecified GPR gets a deterministic non-zero sentinel)
	std::map<int, uint64_t> initialRegs;
	uint64_t initialFlags = 0x202ULL; // IF set

	// Optional stack arguments pushed above the return address (e.g. cdecl / stdcall x86 args)
	std::vector<uint64_t> stackArgs;

	// Expected final register values
	std::map<int, uint64_t> expectedRegs;

	// Registers that must remain unchanged from initialRegs to final state
	std::vector<int> preservedRegs;

	// Optional explicit flags check: (finalFlags & expectedFlagsMask) == expectedFlagsValue
	uint64_t expectedFlagsMask = 0;
	uint64_t expectedFlagsValue = 0;

	// Expected SP delta relative to initial SP after `ret` (default: +ptrSize for normal ret; +ptrSize+N for stdcall)
	int64_t expectedSpDelta = -1; // -1 => auto (+8 on x64, +4 on x86)
	bool checkStackCanaries = true;

	// Control-flow expectations
	bool expectCallbackHit = true;
	bool expectTrampolineHit = true;

	// Differential oracle options when comparing hooked run vs unhooked baseline run
	bool compareStatusFlagsWithBaseline = true;
	bool allowRaxClobberOnEntry = false;

	// Execution safety budget
	uint64_t maxInstructions = 20000;

	// Optional extra memory ranges to pre-map RW into Unicorn (addr, size)
	std::vector<std::pair<uint64_t, size_t>> extraRwRegions;
};

/**
 * Isolated Unicorn x86/x64 emulation runner that mirrors PolyHook-patched memory 1:1
 * and verifies architectural CPU constraints (registers, flags, stack, control flow).
 */
class UnicornDetourRunner {
public:
	explicit UnicornDetourRunner(bool is64);
	~UnicornDetourRunner();

	UnicornDetourRunner(const UnicornDetourRunner&) = delete;
	UnicornDetourRunner& operator=(const UnicornDetourRunner&) = delete;

	bool is64() const { return m_is64; }

	/**
	 * Execute code starting at `entryAddr` in a fresh Unicorn instance with synthetic stack & sentinel.
	 * Explicitly maps `codeRegions` (RX/RWX) and `rwRegions` (RW), and lazily mirrors any additional
	 * PolyHook-allocated internal pages (code caves, valloc2, translation routines) via PLH::MemAccessor::safe_mem_read.
	 */
	CpuSnapshot run(
		uint64_t entryAddr,
		uint64_t callbackAddr,
		uint64_t trampolineAddr,
		uint64_t counterAddr,
		const CpuConstraints& constraints,
		const std::vector<std::pair<uint64_t, size_t>>& preMapRegions = {}
	);

	/**
	 * Full differential + constraint verification across unhooked baseline -> hook() -> reHook() -> unHook().
	 * Uses Catch2 REQUIRE/INFO assertions directly so failures report exact registers, flags, and PC.
	 */
	void verifyDetourLifecycle(
		PLH::Detour& detour,
		uint64_t fnAddr,
		uint64_t callbackAddr,
		uint64_t* trampolinePtr,
		uint64_t counterAddr,
		const CpuConstraints& constraints,
		const std::vector<std::pair<uint64_t, size_t>>& preMapRegions = {},
		bool runRehookCheck = true,
		const std::function<void()>& resetExternalState = {}
	);

	static std::vector<int> allGprs(bool is64);
	static std::vector<int> defaultCalleeSavedRegs(bool is64);

private:
	bool m_is64 = true;
	ExecMemory m_stackStorage;
	ExecMemory m_sentinelStorage;
};

} // namespace PLH::emu
