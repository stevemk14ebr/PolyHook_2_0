#include <Catch.hpp>

#include <climits>
#include <cstring>

#include "polyhook2/Detour/x64Detour.hpp"
#include "UnicornDetourHarness.hpp"
#include "TestUtils.hpp"

using namespace PLH::emu;
using namespace asmjit::x86;

namespace {

constexpr uint64_t kFlagZF = 1ULL << 6;

struct X64TestFixture {
	// 128 KB RWX block ensures findNearestCodeCave's 64 KB forward scan from fnAddr
	// reads cleanly and deterministically locates the reserved code cave on every OS.
	ExecMemory codeMem{kPageSize * 32};
	ExecMemory callbackMem{kPageSize * 2};
	ExecMemory dataMem{kPageSize * 2};
	UnicornDetourRunner runner{true};

	static constexpr size_t kFnOffset = 0x1000;
	static constexpr size_t kHelperOffset = 0x1400;
	static constexpr size_t kCaveOffset = 0x1800;

	uint64_t fnAddr = 0;
	uint64_t callbackAddr = 0;
	uint64_t counterAddr = 0;
	uint64_t* trampHolder = nullptr;

	X64TestFixture() {
		// Pad with int3 (0xCC) so ZydisDisassembler stops cleanly at function boundaries
		// (matching real compiler padding and preventing over-disassembly into trailing bytes).
		codeMem.fill(0, 0xCC, codeMem.size());
		// Reserved code cave at kCaveOffset: ret (0xC3) + 32x int3 (0xCC)
		const uint8_t cavePrefix = 0xC3;
		codeMem.writeBytes(kCaveOffset, &cavePrefix, 1);
		codeMem.fill(kCaveOffset + 1, 0xCC, 32);

		fnAddr = codeMem.addr() + kFnOffset;
		callbackAddr = callbackMem.addr() + 0x100;
		counterAddr = dataMem.addr() + 0x100;
		trampHolder = reinterpret_cast<uint64_t*>(dataMem.data() + 0x180);
		*trampHolder = 0;
		dataMem.fill(0x100, 0, 0x100);
	}

	void emitTarget(const std::function<void(Assembler&)>& emit) {
		const auto bytes = assembleAt(true, fnAddr, emit);
		codeMem.writeBytes(kFnOffset, bytes.data(), bytes.size());
	}

	/**
	 * Assemble a target function containing an embedded 64-bit RIP-relative data slot
	 * bound to `dataLbl`, and return the exact runtime address of that embedded data slot.
	 */
	uint64_t emitTargetWithRipData(
		uint64_t initialDataVal,
		const std::function<void(Assembler&, asmjit::Label)>& emit
	) {
		asmjit::Environment env(asmjit::Arch::kX64);
		asmjit::CodeHolder code;
		REQUIRE(code.init(env, fnAddr) == asmjit::kErrorOk);

		Assembler a(&code);
		const asmjit::Label dataLbl = a.newLabel();
		emit(a, dataLbl);
		a.align(asmjit::AlignMode::kData, 8);
		a.bind(dataLbl);
		a.embedUInt64(initialDataVal);

		REQUIRE(code.flatten() == asmjit::kErrorOk);
		REQUIRE(code.resolveCrossSectionFixups() == asmjit::kErrorOk);
		code.relocateToBase(fnAddr);

		const auto& buf = code.textSection()->buffer();
		codeMem.writeBytes(kFnOffset, buf.data(), buf.size());
		return fnAddr + code.labelOffset(dataLbl);
	}

	void emitCallback(bool callTrampoline = true, uint64_t overrideRet = 0) {
		const auto stub = buildCallbackStub(
			true,
			callbackAddr,
			counterAddr,
			reinterpret_cast<uint64_t>(trampHolder),
			callTrampoline,
			overrideRet
		);
		callbackMem.writeBytes(0x100, stub.data(), stub.size());
	}

	std::vector<std::pair<uint64_t, size_t>> regions() const {
		return {
			{codeMem.addr(), codeMem.size()},
			{callbackMem.addr(), callbackMem.size()},
			{dataMem.addr(), dataMem.size()},
		};
	}
};

} // namespace

TEST_CASE("Unicorn emulated x64 detours - core & control flow", "[Unicorn][x64Detour][ADetour]") {
	PLH::test::registerTestLogger();

	SECTION("Normal arithmetic function with callee-saved frame and full lifecycle") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.push(rbp);
			a.mov(rbp, rsp);
			a.push(rbx);
			a.mov(rbx, rdi);
			a.add(rbx, rsi);
			a.imul(rbx, rbx, 10);
			a.mov(rax, rbx);
			a.pop(rbx);
			a.pop(rbp);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RDI] = 17;
		c.initialRegs[UC_X86_REG_RSI] = 25;
		c.expectedRegs[UC_X86_REG_RAX] = 420;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Loop function in prologue") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto loop = a.newLabel();
			a.xor_(rax, rax);
			a.bind(loop);
			a.inc(rax);
			a.cmp(rax, 5);
			a.jle(loop);
			a.nop();
			a.nop();
			a.nop();
			a.nop();
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::ALL);
		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_RAX] = 6;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Backward jump into prologue with source in range (taken & not-taken)") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto retry = a.newLabel();
			a.push(rdi);
			a.bind(retry);
			a.inc(rax);
			a.cmp(rax, 3);
			a.jl(retry);
			for (int i = 0; i < 6; ++i) a.nop();
			a.pop(rdi);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::ALL);

		CpuConstraints cTaken;
		cTaken.initialRegs[UC_X86_REG_RAX] = 0;
		cTaken.expectedRegs[UC_X86_REG_RAX] = 3;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, cTaken, fx.regions());

		CpuConstraints cSkip;
		cSkip.initialRegs[UC_X86_REG_RAX] = 10;
		cSkip.expectedRegs[UC_X86_REG_RAX] = 11;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, cSkip, fx.regions());
	}

	SECTION("Backward jump into prologue with source out of range") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto target = a.newLabel();
			a.push(rdi);
			a.sub(rsp, 0x30);
			a.bind(target);
			a.inc(rax);
			for (int i = 0; i < 16; ++i) a.nop();
			a.cmp(rax, 2);
			a.jl(target);
			a.add(rsp, 0x30);
			a.pop(rdi);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::ALL);

		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RAX] = 0;
		c.expectedRegs[UC_X86_REG_RAX] = 2;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Early call instruction in prologue is relocated accurately") {
		X64TestFixture fx;
		const uint64_t helperAddr = fx.codeMem.addr() + X64TestFixture::kHelperOffset;
		const auto helperBytes = assembleAt(true, helperAddr, [](Assembler& a) {
			a.add(rax, 0x1000);
			a.ret();
		});
		fx.codeMem.writeBytes(X64TestFixture::kHelperOffset, helperBytes.data(), helperBytes.size());

		fx.emitTarget([helperAddr](Assembler& a) {
			a.sub(rsp, 0x28);
			a.call(helperAddr);
			a.add(rax, 0x337);
			a.add(rsp, 0x28);
			for (int i = 0; i < 4; ++i) a.nop();
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::ALL);

		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RAX] = 0;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Indirect jmp thunk indirection (WinAPI / PLT style)") {
		X64TestFixture fx;
		const uint64_t realImplAddr = fx.codeMem.addr() + X64TestFixture::kHelperOffset;
		const auto implBytes = assembleAt(true, realImplAddr, [](Assembler& a) {
			a.mov(rax, 0xCAFEBABE);
			a.add(rax, rcx);
			for (int i = 0; i < 6; ++i) a.nop();
			a.ret();
		});
		fx.codeMem.writeBytes(X64TestFixture::kHelperOffset, implBytes.data(), implBytes.size());

		// RIP-relative indirect jmp thunk: jmp qword ptr [rip + disp]
		fx.emitTargetWithRipData(realImplAddr, [](Assembler& a, asmjit::Label iatLbl) {
			a.jmp(qword_ptr(iatLbl));
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::ALL);

		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RCX] = 0x10;
		c.expectedRegs[UC_X86_REG_RAX] = 0xCAFEBACE;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Callback override without calling trampoline") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.mov(rax, 0x1111);
			a.add(rax, 0x2222);
			for (int i = 0; i < 4; ++i) a.nop();
			a.ret();
		});
		fx.emitCallback(false, 0xDEADBEEF);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.expectCallbackHit = true;
		c.expectTrampolineHit = false;
		c.expectedRegs[UC_X86_REG_RAX] = 0xDEADBEEF;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}
}

TEST_CASE("Unicorn emulated x64 detour schemes", "[Unicorn][DetourScheme][x64Detour][ADetour]") {
	PLH::test::registerTestLogger();

	SECTION("INPLACE scheme on large function preserves all GPRs and stack") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.mov(rax, 0x1234567890123456ULL);
			a.mov(rbx, 0x6543210987654321ULL);
			a.mov(rcx, 0x1234567890ABCDEFULL);
			a.xor_(rax, rcx);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);

		CpuConstraints c;
		// Function intentionally overwrites RBX; verify all other callee-saved regs stay preserved
		c.preservedRegs = {UC_X86_REG_RBP, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
		c.expectedRegs[UC_X86_REG_RAX] = 0x1234567890123456ULL ^ 0x1234567890ABCDEFULL;
		c.expectedRegs[UC_X86_REG_RBX] = 0x6543210987654321ULL;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("INPLACE fails on medium function, INPLACE_SHORT succeeds with RAX-only clobber") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.mov(rcx, 0x1234567890ABCDEFULL);
			a.mov(rdx, 0x0FEDCBA987654321ULL);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detourFail(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detourFail.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);
		REQUIRE(detourFail.hook() == false);

		PLH::x64Detour detourOk(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detourOk.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE_SHORT);

		CpuConstraints c;
		c.allowRaxClobberOnEntry = true;
		c.expectedRegs[UC_X86_REG_RCX] = 0x1234567890ABCDEFULL;
		c.expectedRegs[UC_X86_REG_RDX] = 0x0FEDCBA987654321ULL;
		fx.runner.verifyDetourLifecycle(detourOk, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("CODE_CAVE scheme succeeds deterministically with reserved code cave") {
		X64TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.mov(rax, 0x1234567890123456ULL);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detourShort(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detourShort.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE_SHORT);
		REQUIRE(detourShort.hook() == false);

		PLH::x64Detour detourCave(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detourCave.setDetourScheme(PLH::x64Detour::detour_scheme_t::CODE_CAVE);

		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1234567890123456ULL;
		fx.runner.verifyDetourLifecycle(detourCave, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("VALLOC2 scheme with RIP-relative translation and back-reference loop") {
		X64TestFixture fx;
		fx.emitTargetWithRipData(0x12345678ULL, [](Assembler& a, asmjit::Label valLbl) {
			auto setRax = a.newLabel();
			auto exitLbl = a.newLabel();
			a.cmp(qword_ptr(valLbl), 0x12345678);
			a.bind(setRax);
			a.cmp(rax, 0x1337);
			a.je(exitLbl);
			a.mov(rax, 0x1337);
			a.jmp(setRax);
			a.bind(exitLbl);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::VALLOC2);

		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RAX] = 0;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}
}

TEST_CASE("Unicorn emulated x64 RIP-relative translations", "[Unicorn][Translation][x64Detour][ADetour]") {
	PLH::test::registerTestLogger();

	auto runRipTest = [](
		const uint64_t initialDataVal,
		const std::function<void(Assembler&, asmjit::Label)>& emitFn,
		const CpuConstraints& constraints,
		PLH::x64Detour::detour_scheme_t scheme = PLH::x64Detour::detour_scheme_t::INPLACE,
		bool checkTranslatedDiagnostic = false
	) {
		X64TestFixture fx;
		const uint64_t dataAddr = fx.emitTargetWithRipData(initialDataVal, emitFn);
		const size_t dataOffset = static_cast<size_t>(dataAddr - fx.codeMem.addr());
		auto resetData = [&]() {
			fx.codeMem.writeBytes(dataOffset, &initialDataVal, sizeof(initialDataVal));
		};
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(scheme);

		fx.runner.verifyDetourLifecycle(
			detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr,
			constraints, fx.regions(), true, resetData
		);

		if (checkTranslatedDiagnostic) {
			REQUIRE(detour.hook() == true);
			const int64_t dist = static_cast<int64_t>(*fx.trampHolder) - static_cast<int64_t>(dataAddr);
			if (dist > INT32_MAX || dist < INT32_MIN) {
				REQUIRE(detour.hasDiagnostic(PLH::Diagnostic::TranslatedInstructions));
			}
			REQUIRE(detour.unHook() == true);
		}
	};

	SECTION("cmp qword ptr [rip + disp], imm32 (ZF=1 and ZF=0)") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(qword_ptr(dataLbl), 0x12345678);
			a.mov(rcx, 0x1337);
			for (int i = 0; i < 16; ++i) a.nop();
			a.ret();
		};
		CpuConstraints cEq;
		cEq.expectedRegs[UC_X86_REG_RCX] = 0x1337;
		cEq.expectedFlagsMask = kFlagZF;
		cEq.expectedFlagsValue = kFlagZF;
		runRipTest(0x12345678ULL, emit, cEq, PLH::x64Detour::detour_scheme_t::INPLACE, true);

		CpuConstraints cNeq;
		cNeq.expectedRegs[UC_X86_REG_RCX] = 0x1337;
		cNeq.expectedFlagsMask = kFlagZF;
		cNeq.expectedFlagsValue = 0;
		runRipTest(0x11111111ULL, emit, cNeq, PLH::x64Detour::detour_scheme_t::INPLACE, false);
	}

	SECTION("add dword ptr [rip + disp], imm32 mutates RIP-relative memory") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.add(dword_ptr(dataLbl), 0x100);
			a.mov(eax, dword_ptr(dataLbl));
			for (int i = 0; i < 16; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		runRipTest(0x1237ULL, emit, c);
	}

	SECTION("cmp word ptr [rip + disp], imm16") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(word_ptr(dataLbl), 0x1234);
			a.mov(rax, 0x1337);
			for (int i = 0; i < 16; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0x00001234ULL, emit, c);
	}

	SECTION("cmp byte ptr [rip + disp], imm8") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(byte_ptr(dataLbl), 0x42);
			a.mov(rax, 0x1337);
			for (int i = 0; i < 16; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0x42ULL, emit, c);
	}

	SECTION("cmp qword ptr [rip + disp], r10") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(qword_ptr(dataLbl), r10);
			a.mov(eax, 0x1337);
			for (int i = 0; i < 16; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_R10] = 0x1122334455667788ULL;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0x1122334455667788ULL, emit, c);
	}

	SECTION("cmp eax, dword ptr [rip + disp]") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(eax, dword_ptr(dataLbl));
			for (int i = 0; i < 20; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RAX] = 0xAABBCCDDULL;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0xAABBCCDDULL, emit, c);
	}

	SECTION("cmp word ptr [rip + disp], bx") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(word_ptr(dataLbl), bx);
			for (int i = 0; i < 20; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_RBX] = 0x0000BEEFULL;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0xBEEFULL, emit, c);
	}

	SECTION("cmp r15b, byte ptr [rip + disp]") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(r15b, byte_ptr(dataLbl));
			for (int i = 0; i < 20; ++i) a.nop();
			a.ret();
		};
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_R15] = 0x5AULL;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0x5AULL, emit, c);
	}

	SECTION("lea rax, [rip + disp] resolves exact original data address") {
		X64TestFixture fx;
		const uint64_t dataAddr = fx.emitTargetWithRipData(0xCAFEBABEULL, [](Assembler& a, asmjit::Label dataLbl) {
			a.lea(rax, ptr(dataLbl));
			for (int i = 0; i < 20; ++i) a.nop();
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x64Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setDetourScheme(PLH::x64Detour::detour_scheme_t::INPLACE);

		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_RAX] = dataAddr;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("INPLACE_SHORT with RIP-relative translation") {
		auto emit = [](Assembler& a, asmjit::Label dataLbl) {
			a.cmp(qword_ptr(dataLbl), 0x12345678);
			a.mov(rax, 0x1337);
			a.ret();
		};
		CpuConstraints c;
		c.allowRaxClobberOnEntry = true;
		c.expectedRegs[UC_X86_REG_RAX] = 0x1337;
		c.expectedFlagsMask = kFlagZF;
		c.expectedFlagsValue = kFlagZF;
		runRipTest(0x12345678ULL, emit, c, PLH::x64Detour::detour_scheme_t::INPLACE_SHORT);
	}
}
