#include "UnicornDetourHarness.hpp"

#include <Catch.hpp>

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <stdexcept>

#ifdef POLYHOOK2_OS_WINDOWS
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#else
#include <sys/mman.h>
#endif

namespace PLH::emu {

namespace {

constexpr uint8_t kStackCanaryByte = 0xA5;
constexpr size_t kStackBytes = kPageSize * 16; // 64 KB isolated synthetic stack
constexpr size_t kCanaryWindowBytes = 128;
constexpr size_t kMaxLazyMirroredPages = 64;

struct RunContext {
	uc_engine* uc = nullptr;
	bool is64 = true;
	uint64_t targetAddr = 0;
	uint64_t callbackAddr = 0;
	uint64_t trampolineAddr = 0;
	uint64_t sentinelAddr = 0;
	uint64_t maxInstructions = 20000;
	CpuSnapshot* snap = nullptr;
	std::set<uint64_t> mappedPages;
	size_t lazyMirroredPages = 0;
	PLH::MemAccessor memAccessor;
};

void onCodeHook(uc_engine* uc, uint64_t address, uint32_t /*size*/, void* userData) {
	auto* ctx = static_cast<RunContext*>(userData);
	ctx->snap->pc = address;
	ctx->snap->instructionCount++;

	if (address == ctx->targetAddr) {
		ctx->snap->hitTarget = true;
	}
	if (ctx->callbackAddr != 0 && address == ctx->callbackAddr) {
		ctx->snap->hitCallback = true;
	}
	if (ctx->trampolineAddr != 0 && address == ctx->trampolineAddr) {
		ctx->snap->hitTrampoline = true;
	}

	if (ctx->snap->instructionCount > ctx->maxInstructions) {
		ctx->snap->error = UC_ERR_EXCEPTION;
		ctx->snap->errorMessage = "Exceeded max emulated instruction budget (possible infinite loop)";
		uc_emu_stop(uc);
	}
}

bool onUnmappedMemHook(
	uc_engine* uc,
	uc_mem_type type,
	uint64_t address,
	int /*size*/,
	int64_t /*value*/,
	void* userData
) {
	auto* ctx = static_cast<RunContext*>(userData);

	// Only lazily mirror read/fetch pages (e.g. PolyHook internal trampolines, code caves,
	// valloc2 regions, asmjit translation stubs, or read-only RIP-relative constants).
	if (type != UC_MEM_FETCH_UNMAPPED && type != UC_MEM_READ_UNMAPPED) {
		return false;
	}

	if (ctx->lazyMirroredPages >= kMaxLazyMirroredPages) {
		return false;
	}

	const uint64_t pageBase = alignPageDown(address);
	if (pageBase == 0 || ctx->mappedPages.count(pageBase) != 0) {
		return false;
	}

	std::vector<uint8_t> pageBuf(kPageSize, 0);
	size_t bytesRead = 0;
	if (!ctx->memAccessor.safe_mem_read(pageBase, reinterpret_cast<uint64_t>(pageBuf.data()), kPageSize, bytesRead) ||
		bytesRead == 0) {
		return false;
	}

	const uint32_t prot = (type == UC_MEM_FETCH_UNMAPPED)
		? (UC_PROT_READ | UC_PROT_EXEC)
		: (UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC);

	if (uc_mem_map(uc, pageBase, kPageSize, prot) != UC_ERR_OK) {
		return false;
	}
	if (uc_mem_write(uc, pageBase, pageBuf.data(), kPageSize) != UC_ERR_OK) {
		return false;
	}

	ctx->mappedPages.insert(pageBase);
	ctx->lazyMirroredPages++;
	return true;
}

bool mapHostRange(
	uc_engine* uc,
	std::set<uint64_t>& mappedPages,
	const PLH::MemAccessor& accessor,
	uint64_t startAddr,
	size_t sizeBytes,
	uint32_t prot
) {
	if (startAddr == 0 || sizeBytes == 0) {
		return true;
	}

	const uint64_t firstPage = alignPageDown(startAddr);
	const uint64_t endPage = alignPageUp(startAddr + sizeBytes);

	std::vector<uint8_t> pageBuf(kPageSize, 0);
	for (uint64_t page = firstPage; page < endPage; page += kPageSize) {
		size_t bytesRead = 0;
		if (!accessor.safe_mem_read(page, reinterpret_cast<uint64_t>(pageBuf.data()), kPageSize, bytesRead) ||
			bytesRead == 0) {
			return false;
		}
		if (mappedPages.count(page) == 0) {
			if (uc_mem_map(uc, page, kPageSize, prot) != UC_ERR_OK) {
				return false;
			}
			mappedPages.insert(page);
		} else {
			// Ensure permissions are upgraded if a page was previously mapped more restrictively.
			uc_mem_protect(uc, page, kPageSize, prot);
		}
		if (uc_mem_write(uc, page, pageBuf.data(), kPageSize) != UC_ERR_OK) {
			return false;
		}
	}
	return true;
}

std::string regName(int reg) {
	switch (reg) {
	case UC_X86_REG_RAX: return "RAX";
	case UC_X86_REG_RBX: return "RBX";
	case UC_X86_REG_RCX: return "RCX";
	case UC_X86_REG_RDX: return "RDX";
	case UC_X86_REG_RSI: return "RSI";
	case UC_X86_REG_RDI: return "RDI";
	case UC_X86_REG_RBP: return "RBP";
	case UC_X86_REG_RSP: return "RSP";
	case UC_X86_REG_R8:  return "R8";
	case UC_X86_REG_R9:  return "R9";
	case UC_X86_REG_R10: return "R10";
	case UC_X86_REG_R11: return "R11";
	case UC_X86_REG_R12: return "R12";
	case UC_X86_REG_R13: return "R13";
	case UC_X86_REG_R14: return "R14";
	case UC_X86_REG_R15: return "R15";
	case UC_X86_REG_EAX: return "EAX";
	case UC_X86_REG_EBX: return "EBX";
	case UC_X86_REG_ECX: return "ECX";
	case UC_X86_REG_EDX: return "EDX";
	case UC_X86_REG_ESI: return "ESI";
	case UC_X86_REG_EDI: return "EDI";
	case UC_X86_REG_EBP: return "EBP";
	case UC_X86_REG_ESP: return "ESP";
	default: return "REG#" + std::to_string(reg);
	}
}

uint64_t defaultSentinelForReg(bool is64, size_t idx) {
	if (is64) {
		return 0x1100000022000000ULL + static_cast<uint64_t>(idx + 1) * 0x0001000100010001ULL;
	}
	return 0x11002200ULL + static_cast<uint64_t>(idx + 1) * 0x00110011ULL;
}

} // namespace

ExecMemory::ExecMemory(size_t sizeBytes)
	: m_size(static_cast<size_t>(alignPageUp(sizeBytes))) {
#ifdef POLYHOOK2_OS_WINDOWS
	m_ptr = static_cast<uint8_t*>(
		VirtualAlloc(nullptr, m_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
	);
	if (!m_ptr) {
		throw std::runtime_error("VirtualAlloc failed in ExecMemory");
	}
#else
	void* mem = mmap(
		nullptr,
		m_size,
		PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS,
		-1,
		0
	);
	if (mem == MAP_FAILED) {
		throw std::runtime_error("mmap failed in ExecMemory");
	}
	m_ptr = static_cast<uint8_t*>(mem);
#endif
	std::memset(m_ptr, 0xCC, m_size);
}

ExecMemory::~ExecMemory() {
	if (!m_ptr) {
		return;
	}
#ifdef POLYHOOK2_OS_WINDOWS
	VirtualFree(m_ptr, 0, MEM_RELEASE);
#else
	munmap(m_ptr, m_size);
#endif
	m_ptr = nullptr;
}

void ExecMemory::writeBytes(size_t offset, const void* src, size_t len) {
	if (offset + len > m_size) {
		throw std::out_of_range("ExecMemory::writeBytes out of bounds");
	}
	std::memcpy(m_ptr + offset, src, len);
}

void ExecMemory::fill(size_t offset, uint8_t value, size_t len) {
	if (offset + len > m_size) {
		throw std::out_of_range("ExecMemory::fill out of bounds");
	}
	std::memset(m_ptr + offset, value, len);
}

std::vector<uint8_t> assembleAt(
	bool is64,
	uint64_t baseAddr,
	const std::function<void(asmjit::x86::Assembler&)>& emit
) {
	asmjit::Environment env(is64 ? asmjit::Arch::kX64 : asmjit::Arch::kX86);
	asmjit::CodeHolder code;
	const auto initErr = code.init(env, baseAddr);
	if (initErr != asmjit::kErrorOk) {
		throw std::runtime_error(std::string("AsmJit init failed: ") + asmjit::DebugUtils::errorAsString(initErr));
	}

	asmjit::x86::Assembler a(&code);
	emit(a);

	const auto flattenErr = code.flatten();
	if (flattenErr != asmjit::kErrorOk) {
		throw std::runtime_error(std::string("AsmJit flatten failed: ") + asmjit::DebugUtils::errorAsString(flattenErr));
	}
	const auto relocErr = code.resolveCrossSectionFixups();
	if (relocErr != asmjit::kErrorOk) {
		throw std::runtime_error(std::string("AsmJit resolveCrossSectionFixups failed: ") + asmjit::DebugUtils::errorAsString(relocErr));
	}
	code.relocateToBase(baseAddr);

	const auto& buf = code.textSection()->buffer();
	return std::vector<uint8_t>(buf.data(), buf.data() + buf.size());
}

std::vector<uint8_t> buildCallbackStub(
	bool is64,
	uint64_t stubAddr,
	uint64_t counterAddr,
	uint64_t trampolinePtrAddr,
	bool callTrampoline,
	uint64_t overrideReturnVal
) {
	return assembleAt(is64, stubAddr, [&](asmjit::x86::Assembler& a) {
		using namespace asmjit::x86;
		if (is64) {
			a.pushfq();
			a.push(rax);
			a.mov(rax, counterAddr);
			a.inc(qword_ptr(rax));
			a.pop(rax);
			a.popfq();

			if (callTrampoline) {
				// Tail-jump to *trampolinePtrAddr while preserving all 16 GPRs, RFLAGS, and RSP.
				a.push(rax);
				a.mov(rax, trampolinePtrAddr);
				a.mov(rax, qword_ptr(rax));
				a.xchg(qword_ptr(rsp), rax);
				a.ret();
			} else {
				a.mov(rax, overrideReturnVal);
				a.ret();
			}
		} else {
			a.pushfd();
			a.push(eax);
			a.mov(eax, static_cast<uint32_t>(counterAddr));
			a.inc(dword_ptr(eax));
			a.pop(eax);
			a.popfd();

			if (callTrampoline) {
				a.push(eax);
				a.mov(eax, static_cast<uint32_t>(trampolinePtrAddr));
				a.mov(eax, dword_ptr(eax));
				a.xchg(dword_ptr(esp), eax);
				a.ret();
			} else {
				a.mov(eax, static_cast<uint32_t>(overrideReturnVal));
				a.ret();
			}
		}
	});
}

UnicornDetourRunner::UnicornDetourRunner(bool is64)
	: m_is64(is64),
	  m_stackStorage(kStackBytes),
	  m_sentinelStorage(kPageSize) {
	m_sentinelStorage.fill(0, 0xF4, kPageSize); // HLT sentinel page
}

UnicornDetourRunner::~UnicornDetourRunner() = default;

std::vector<int> UnicornDetourRunner::allGprs(bool is64) {
	if (is64) {
		return {
			UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
			UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP,
			UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
			UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
		};
	}
	return {
		UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
		UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP
	};
}

std::vector<int> UnicornDetourRunner::defaultCalleeSavedRegs(bool is64) {
	if (is64) {
#ifdef POLYHOOK2_OS_WINDOWS
		return {
			UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RSI,
			UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
		};
#else
		return {
			UC_X86_REG_RBX, UC_X86_REG_RBP,
			UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
		};
#endif
	}
	return {
		UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP
	};
}

CpuSnapshot UnicornDetourRunner::run(
	uint64_t entryAddr,
	uint64_t callbackAddr,
	uint64_t trampolineAddr,
	uint64_t counterAddr,
	const CpuConstraints& constraints,
	const std::vector<std::pair<uint64_t, size_t>>& preMapRegions
) {
	CpuSnapshot snap;
	uc_engine* uc = nullptr;
	const uc_mode mode = m_is64 ? UC_MODE_64 : UC_MODE_32;
	snap.error = uc_open(UC_ARCH_X86, mode, &uc);
	if (snap.error != UC_ERR_OK) {
		snap.errorMessage = std::string("uc_open failed: ") + uc_strerror(snap.error);
		return snap;
	}

	struct UcGuard {
		uc_engine* engine;
		~UcGuard() {
			if (engine) {
				uc_close(engine);
			}
		}
	} guard{uc};

	RunContext ctx;
	ctx.uc = uc;
	ctx.is64 = m_is64;
	ctx.targetAddr = entryAddr;
	ctx.callbackAddr = callbackAddr;
	ctx.trampolineAddr = trampolineAddr;
	ctx.sentinelAddr = m_sentinelStorage.addr();
	ctx.maxInstructions = constraints.maxInstructions;
	ctx.snap = &snap;

	// 1. Map isolated synthetic stack (filled with canary byte 0xA5) + return sentinel page
	const uint64_t stackBase = m_stackStorage.addr();
	std::vector<uint8_t> stackInit(kStackBytes, kStackCanaryByte);
	if (uc_mem_map(uc, stackBase, kStackBytes, UC_PROT_READ | UC_PROT_WRITE) != UC_ERR_OK ||
		uc_mem_write(uc, stackBase, stackInit.data(), kStackBytes) != UC_ERR_OK) {
		snap.error = UC_ERR_MAP;
		snap.errorMessage = "Failed to map synthetic stack in Unicorn";
		return snap;
	}
	for (uint64_t p = stackBase; p < stackBase + kStackBytes; p += kPageSize) {
		ctx.mappedPages.insert(p);
	}

	const uint64_t sentinelBase = m_sentinelStorage.addr();
	std::vector<uint8_t> sentinelBytes(kPageSize, 0xF4);
	if (uc_mem_map(uc, sentinelBase, kPageSize, UC_PROT_READ | UC_PROT_EXEC) != UC_ERR_OK ||
		uc_mem_write(uc, sentinelBase, sentinelBytes.data(), kPageSize) != UC_ERR_OK) {
		snap.error = UC_ERR_MAP;
		snap.errorMessage = "Failed to map return sentinel page in Unicorn";
		return snap;
	}
	ctx.mappedPages.insert(sentinelBase);

	// 2. Pre-map all caller-specified code & RW data regions 1:1 from host memory
	if (!mapHostRange(uc, ctx.mappedPages, ctx.memAccessor, entryAddr, kPageSize, UC_PROT_ALL)) {
		snap.error = UC_ERR_MAP;
		snap.errorMessage = "Failed to mirror entry page";
		return snap;
	}
	if (callbackAddr != 0) {
		mapHostRange(uc, ctx.mappedPages, ctx.memAccessor, callbackAddr, kPageSize, UC_PROT_ALL);
	}
	if (trampolineAddr != 0) {
		mapHostRange(uc, ctx.mappedPages, ctx.memAccessor, trampolineAddr, kPageSize, UC_PROT_ALL);
	}
	if (counterAddr != 0) {
		mapHostRange(uc, ctx.mappedPages, ctx.memAccessor, counterAddr, sizeof(uint64_t), UC_PROT_ALL);
		// Zero counter inside Unicorn before each run
		const uint64_t zero = 0;
		uc_mem_write(uc, counterAddr, &zero, m_is64 ? sizeof(uint64_t) : sizeof(uint32_t));
	}
	for (const auto& [addr, sz] : preMapRegions) {
		mapHostRange(uc, ctx.mappedPages, ctx.memAccessor, addr, sz, UC_PROT_ALL);
	}
	for (const auto& [addr, sz] : constraints.extraRwRegions) {
		mapHostRange(uc, ctx.mappedPages, ctx.memAccessor, addr, sz, UC_PROT_ALL);
	}

	// 3. Prepare synthetic stack layout:
	//    [ ... canary ... ][ retAddr ][ arg0 ][ arg1 ]...[ ... canary ... ]
	//    Keep 16-byte alignment before the simulated CALL pushes return address.
	const uint64_t ptrSize = m_is64 ? 8ULL : 4ULL;
	const uint64_t argsBytes = static_cast<uint64_t>(constraints.stackArgs.size()) * ptrSize;
	uint64_t spAfterRet = (stackBase + kStackBytes / 2) & ~0xFULL;
	const uint64_t initialSp = spAfterRet - ptrSize;

	// Push stack arguments at [initialSp + ptrSize ...]
	for (size_t i = 0; i < constraints.stackArgs.size(); ++i) {
		const uint64_t argAddr = spAfterRet + static_cast<uint64_t>(i) * ptrSize;
		if (m_is64) {
			const uint64_t v = constraints.stackArgs[i];
			uc_mem_write(uc, argAddr, &v, sizeof(v));
		} else {
			const uint32_t v = static_cast<uint32_t>(constraints.stackArgs[i]);
			uc_mem_write(uc, argAddr, &v, sizeof(v));
		}
	}

	// Push return sentinel address at [initialSp]
	if (m_is64) {
		const uint64_t retAddr = sentinelBase;
		uc_mem_write(uc, initialSp, &retAddr, sizeof(retAddr));
	} else {
		const uint32_t retAddr = static_cast<uint32_t>(sentinelBase);
		uc_mem_write(uc, initialSp, &retAddr, sizeof(retAddr));
	}

	// 4. Initialize GPRs, SP, and EFLAGS/RFLAGS
	const auto gprs = allGprs(m_is64);
	for (size_t i = 0; i < gprs.size(); ++i) {
		const int reg = gprs[i];
		const auto it = constraints.initialRegs.find(reg);
		const uint64_t val = (it != constraints.initialRegs.end()) ? it->second : defaultSentinelForReg(m_is64, i);
		if (m_is64) {
			uc_reg_write(uc, reg, &val);
		} else {
			const uint32_t v32 = static_cast<uint32_t>(val);
			uc_reg_write(uc, reg, &v32);
		}
	}
	if (m_is64) {
		uc_reg_write(uc, UC_X86_REG_RSP, &initialSp);
		uc_reg_write(uc, UC_X86_REG_EFLAGS, &constraints.initialFlags);
	} else {
		const uint32_t sp32 = static_cast<uint32_t>(initialSp);
		const uint32_t fl32 = static_cast<uint32_t>(constraints.initialFlags);
		uc_reg_write(uc, UC_X86_REG_ESP, &sp32);
		uc_reg_write(uc, UC_X86_REG_EFLAGS, &fl32);
	}

	// 5. Register instruction tracer + lazy page mirror hooks
	uc_hook codeHook = 0;
	uc_hook memHook = 0;
	uc_hook_add(uc, &codeHook, UC_HOOK_CODE, reinterpret_cast<void*>(&onCodeHook), &ctx, 1, 0);
	uc_hook_add(
		uc,
		&memHook,
		UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
		reinterpret_cast<void*>(&onUnmappedMemHook),
		&ctx,
		1,
		0
	);

	// 6. Run emulation until return sentinel address is reached
	const uc_err emuErr = uc_emu_start(uc, entryAddr, sentinelBase, 0, constraints.maxInstructions);
	if (snap.error == UC_ERR_OK && emuErr != UC_ERR_OK) {
		snap.error = emuErr;
		snap.errorMessage = std::string("uc_emu_start failed: ") + uc_strerror(emuErr);
	}

	// 7. Capture final architectural state
	for (int reg : gprs) {
		if (m_is64) {
			uint64_t val = 0;
			uc_reg_read(uc, reg, &val);
			snap.regs[reg] = val;
		} else {
			uint32_t val = 0;
			uc_reg_read(uc, reg, &val);
			snap.regs[reg] = val;
		}
	}
	if (m_is64) {
		uc_reg_read(uc, UC_X86_REG_RSP, &snap.sp);
		uc_reg_read(uc, UC_X86_REG_RIP, &snap.pc);
		uc_reg_read(uc, UC_X86_REG_EFLAGS, &snap.flags);
	} else {
		uint32_t sp32 = 0, pc32 = 0, fl32 = 0;
		uc_reg_read(uc, UC_X86_REG_ESP, &sp32);
		uc_reg_read(uc, UC_X86_REG_EIP, &pc32);
		uc_reg_read(uc, UC_X86_REG_EFLAGS, &fl32);
		snap.sp = sp32;
		snap.pc = pc32;
		snap.flags = fl32;
	}

	if (counterAddr != 0) {
		if (m_is64) {
			uint64_t cnt = 0;
			uc_mem_read(uc, counterAddr, &cnt, sizeof(cnt));
			snap.callbackCounter = cnt;
		} else {
			uint32_t cnt = 0;
			uc_mem_read(uc, counterAddr, &cnt, sizeof(cnt));
			snap.callbackCounter = cnt;
		}
	}

	// Verify stack canary guard band above arguments remained untouched
	const uint64_t upperCanaryStart = spAfterRet + argsBytes + 16;
	std::vector<uint8_t> upperCanary(kCanaryWindowBytes, 0);
	uc_mem_read(uc, upperCanaryStart, upperCanary.data(), upperCanary.size());
	const bool upperOk = std::all_of(upperCanary.begin(), upperCanary.end(), [](uint8_t b) {
		return b == kStackCanaryByte;
	});

	// Also verify bottom of stack (far below frame) was not corrupted by runaway pushes
	std::vector<uint8_t> lowerCanary(kCanaryWindowBytes, 0);
	uc_mem_read(uc, stackBase + 64, lowerCanary.data(), lowerCanary.size());
	const bool lowerOk = std::all_of(lowerCanary.begin(), lowerCanary.end(), [](uint8_t b) {
		return b == kStackCanaryByte;
	});
	snap.stackCanariesIntact = upperOk && lowerOk;

	return snap;
}

void UnicornDetourRunner::verifyDetourLifecycle(
	PLH::Detour& detour,
	uint64_t fnAddr,
	uint64_t callbackAddr,
	uint64_t* trampolinePtr,
	uint64_t counterAddr,
	const CpuConstraints& constraints,
	const std::vector<std::pair<uint64_t, size_t>>& preMapRegions,
	bool runRehookCheck,
	const std::function<void()>& resetExternalState
) {
	const uint64_t ptrSize = m_is64 ? 8ULL : 4ULL;
	const uint64_t spAfterRet = (m_stackStorage.addr() + kStackBytes / 2) & ~0xFULL;
	const uint64_t initialSp = spAfterRet - ptrSize;
	const int64_t expectedDelta = (constraints.expectedSpDelta >= 0)
		? constraints.expectedSpDelta
		: static_cast<int64_t>(ptrSize);
	const uint64_t expectedFinalSp = static_cast<uint64_t>(static_cast<int64_t>(initialSp) + expectedDelta);

	// Helper to check a snapshot against explicit CPU constraints
	auto checkSnapshot = [&](const std::string& phase, const CpuSnapshot& snap, bool expectCb, bool expectTramp, const CpuSnapshot* baseline) {
		INFO("Phase: " << phase << " | PC=0x" << std::hex << snap.pc
			<< " | insns=" << std::dec << snap.instructionCount
			<< " | err=" << snap.errorMessage);
		REQUIRE(snap.error == UC_ERR_OK);
		REQUIRE(snap.pc == m_sentinelStorage.addr());
		REQUIRE(snap.hitTarget);
		REQUIRE(snap.hitCallback == expectCb);
		REQUIRE(snap.callbackCounter == (expectCb ? 1ULL : 0ULL));
		if (expectTramp) {
			REQUIRE(snap.hitTrampoline);
		}
		REQUIRE(snap.sp == expectedFinalSp);
		if (constraints.checkStackCanaries) {
			REQUIRE(snap.stackCanariesIntact);
		}

		// Verify preserved registers match their exact initial values
		const auto gprs = allGprs(m_is64);
		const auto& preserved = constraints.preservedRegs.empty()
			? defaultCalleeSavedRegs(m_is64)
			: constraints.preservedRegs;
		for (int reg : preserved) {
			if (constraints.allowRaxClobberOnEntry && (reg == UC_X86_REG_RAX || reg == UC_X86_REG_EAX)) {
				continue;
			}
			const auto itInit = constraints.initialRegs.find(reg);
			uint64_t initVal = 0;
			if (itInit != constraints.initialRegs.end()) {
				initVal = itInit->second;
			} else {
				const auto pos = static_cast<size_t>(std::find(gprs.begin(), gprs.end(), reg) - gprs.begin());
				initVal = defaultSentinelForReg(m_is64, pos);
			}
			INFO("Preserved register mismatch: " << regName(reg));
			REQUIRE(snap.regs.at(reg) == initVal);
		}

		// Verify explicit expected register constraints (on hooked/baseline if trampoline runs, or hooked only if override)
		if (expectTramp || expectCb) {
			for (const auto& [reg, expVal] : constraints.expectedRegs) {
				INFO("Expected register mismatch: " << regName(reg));
				REQUIRE(snap.regs.at(reg) == expVal);
			}
		}

		if (constraints.expectedFlagsMask != 0 && (expectTramp || !expectCb)) {
			REQUIRE((snap.flags & constraints.expectedFlagsMask) == (constraints.expectedFlagsValue & constraints.expectedFlagsMask));
		}

		// Differential check against unhooked baseline when trampoline executes original code
		// or when verifying restored bytes after unHook()
		if (baseline != nullptr && (expectTramp || !expectCb)) {
			for (int reg : gprs) {
				if (expectCb && constraints.allowRaxClobberOnEntry && (reg == UC_X86_REG_RAX || reg == UC_X86_REG_EAX)) {
					if (constraints.expectedRegs.count(reg) == 0) {
						continue;
					}
				}
				INFO("Baseline vs actual register divergence on " << regName(reg));
				REQUIRE(snap.regs.at(reg) == baseline->regs.at(reg));
			}
			if (constraints.compareStatusFlagsWithBaseline) {
				INFO("Baseline flags=0x" << std::hex << (baseline->flags & kStatusFlagsMask)
					<< " vs actual=0x" << (snap.flags & kStatusFlagsMask));
				REQUIRE((snap.flags & kStatusFlagsMask) == (baseline->flags & kStatusFlagsMask));
			}
		}
	};

	auto regionsWithTrampHolder = preMapRegions;
	if (trampolinePtr != nullptr) {
		regionsWithTrampHolder.emplace_back(reinterpret_cast<uint64_t>(trampolinePtr), sizeof(uint64_t));
	}

	// Step 1: Unhooked baseline execution
	if (resetExternalState) {
		resetExternalState();
	}
	const CpuSnapshot baseline = run(fnAddr, callbackAddr, 0, counterAddr, constraints, regionsWithTrampHolder);
	checkSnapshot("baseline (unhooked)", baseline, false, false, nullptr);

	// Step 2: Hook and emulate
	REQUIRE(detour.hook() == true);
	REQUIRE(*trampolinePtr != 0);

	if (resetExternalState) {
		resetExternalState();
	}
	const CpuSnapshot hooked = run(
		fnAddr,
		callbackAddr,
		*trampolinePtr,
		counterAddr,
		constraints,
		regionsWithTrampHolder
	);
	checkSnapshot("hooked", hooked, constraints.expectCallbackHit, constraints.expectTrampolineHit, &baseline);

	// Step 3: reHook() and re-emulate
	if (runRehookCheck) {
		REQUIRE(detour.reHook() == true);
		if (resetExternalState) {
			resetExternalState();
		}
		const CpuSnapshot rehooked = run(
			fnAddr,
			callbackAddr,
			*trampolinePtr,
			counterAddr,
			constraints,
			regionsWithTrampHolder
		);
		checkSnapshot("reHooked", rehooked, constraints.expectCallbackHit, constraints.expectTrampolineHit, &baseline);
	}

	// Step 4: unHook() and verify restored bytes behave identically to baseline without triggering callback
	REQUIRE(detour.unHook() == true);
	if (resetExternalState) {
		resetExternalState();
	}
	const CpuSnapshot unhooked = run(fnAddr, callbackAddr, 0, counterAddr, constraints, regionsWithTrampHolder);
	checkSnapshot("unHooked", unhooked, false, false, &baseline);
}

} // namespace PLH::emu
