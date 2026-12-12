#include <Catch.hpp>

#include <cstring>

#include "polyhook2/Detour/x86Detour.hpp"
#include "UnicornDetourHarness.hpp"
#include "TestUtils.hpp"

using namespace PLH::emu;
using namespace asmjit::x86;

namespace {

constexpr uint64_t kFlagZF = 1ULL << 6;

struct X86TestFixture {
	ExecMemory codeMem{kPageSize * 4};
	ExecMemory callbackMem{kPageSize * 2};
	ExecMemory dataMem{kPageSize * 2};
	UnicornDetourRunner runner{false};

	uint64_t fnAddr = 0;
	uint64_t callbackAddr = 0;
	uint64_t counterAddr = 0;
	uint64_t* trampHolder = nullptr;

	X86TestFixture() {
		// Pad with int3 (0xCC) so ZydisDisassembler stops cleanly at function boundaries.
		codeMem.fill(0, 0xCC, codeMem.size());
		fnAddr = codeMem.addr() + 0x400;
		callbackAddr = callbackMem.addr() + 0x100;
		counterAddr = dataMem.addr() + 0x100;
		trampHolder = reinterpret_cast<uint64_t*>(dataMem.data() + 0x180);
		*trampHolder = 0;
		dataMem.fill(0x100, 0, 0x100);
	}

	void emitTarget(const std::function<void(Assembler&)>& emit) {
		const auto bytes = assembleAt(false, fnAddr, emit);
		codeMem.writeBytes(0x400, bytes.data(), bytes.size());
	}

	void emitCallback(bool callTrampoline = true, uint64_t overrideRet = 0) {
		const auto stub = buildCallbackStub(
			false,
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

TEST_CASE("Unicorn emulated x86 detours - core & control flow", "[Unicorn][x86Detour][ADetour]") {
	PLH::test::registerTestLogger();

	SECTION("Normal cdecl function with stack arguments and full lifecycle") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.push(ebp);
			a.mov(ebp, esp);
			a.push(ebx);
			a.mov(eax, dword_ptr(ebp, 8));
			a.mov(ebx, dword_ptr(ebp, 12));
			a.add(eax, ebx);
			a.imul(eax, eax, 10);
			a.pop(ebx);
			a.pop(ebp);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.stackArgs = {17, 25};
		c.expectedRegs[UC_X86_REG_EAX] = 420;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Loop function in prologue") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto start = a.newLabel();
			a.xor_(eax, eax);
			a.bind(start);
			a.inc(eax);
			a.cmp(eax, 5);
			a.jle(start);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_EAX] = 6;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Backward jump into prologue with source in range") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto retry = a.newLabel();
			a.push(ebp);
			a.mov(ebp, esp);
			a.bind(retry);
			a.inc(eax);
			a.cmp(eax, 4);
			a.jl(retry);
			a.nop();
			a.nop();
			a.nop();
			a.nop();
			a.pop(ebp);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_EAX] = 1;
		c.expectedRegs[UC_X86_REG_EAX] = 4;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Backward jump into prologue with source out of range") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto loopHead = a.newLabel();
			a.push(ebp);
			a.bind(loopHead);
			a.mov(ebp, esp);
			a.dec(ecx);
			a.nop();
			a.nop();
			a.nop();
			a.nop();
			a.cmp(ecx, 0);
			a.jg(loopHead); // backward jump from >10 bytes into prologue
			a.mov(eax, 0x777);
			a.pop(ebp);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.initialRegs[UC_X86_REG_ECX] = 3;
		c.expectedRegs[UC_X86_REG_ECX] = 0;
		c.expectedRegs[UC_X86_REG_EAX] = 0x777;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Test instruction in prologue preserves flags and memory semantics (hookMe4)") {
		X86TestFixture fx;
		const uint64_t structAddr = fx.dataMem.addr() + 0x200;
		fx.dataMem.fill(0x200, 0, 0x80);

		fx.emitTarget([](Assembler& a) {
			a.push(ebp);
			a.mov(ebp, esp);
			a.push(esi);
			a.mov(esi, dword_ptr(ebp, 8));
			a.test(byte_ptr(esi, 0x30), 0x02);
			a.pop(esi);
			a.pop(ebp);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);

		// Bit 0x02 set -> ZF == 0
		const uint8_t bitSet = 0x02;
		fx.dataMem.writeBytes(0x230, &bitSet, 1);
		CpuConstraints cSet;
		cSet.stackArgs = {structAddr};
		cSet.expectedFlagsMask = kFlagZF;
		cSet.expectedFlagsValue = 0;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, cSet, fx.regions());

		// Bit 0x02 clear -> ZF == 1
		const uint8_t bitClear = 0x00;
		fx.dataMem.writeBytes(0x230, &bitClear, 1);
		CpuConstraints cClr;
		cClr.stackArgs = {structAddr};
		cClr.expectedFlagsMask = kFlagZF;
		cClr.expectedFlagsValue = kFlagZF;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, cClr, fx.regions());
	}

	SECTION("Early call instruction in prologue is relocated accurately") {
		X86TestFixture fx;
		const uint64_t helperAddr = fx.codeMem.addr() + 0x900;
		const auto helperBytes = assembleAt(false, helperAddr, [](Assembler& a) {
			a.add(eax, 0x1000);
			a.ret();
		});
		fx.codeMem.writeBytes(0x900, helperBytes.data(), helperBytes.size());

		fx.emitTarget([helperAddr](Assembler& a) {
			a.call(helperAddr);
			a.add(eax, 0x337);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setIsFollowCallOnFnAddress(false);

		CpuConstraints c;
		c.initialRegs[UC_X86_REG_EAX] = 0;
		c.expectedRegs[UC_X86_REG_EAX] = 0x1337;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("PIC routine returning ESP returns original post-call PC (#215)") {
		X86TestFixture fx;
		// Standard x86 PIC thunk: mov eax, [esp]; ret
		const uint64_t thunkAddr = fx.codeMem.addr() + 0x900;
		const auto thunkBytes = assembleAt(false, thunkAddr, [](Assembler& a) {
			a.mov(eax, dword_ptr(esp));
			a.ret();
		});
		fx.codeMem.writeBytes(0x900, thunkBytes.data(), thunkBytes.size());

		fx.emitTarget([thunkAddr](Assembler& a) {
			a.call(thunkAddr);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setIsFollowCallOnFnAddress(false);

		CpuConstraints c;
		// `call rel32` is 5 bytes, so original post-call address is fnAddr + 5
		c.expectedRegs[UC_X86_REG_EAX] = static_cast<uint32_t>(fx.fnAddr + 5);
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());

		REQUIRE(detour.hook() == true);
		REQUIRE(detour.hasDiagnostic(PLH::Diagnostic::FixedCallToRoutineReadingSP));
		REQUIRE(detour.unHook() == true);
	}

	SECTION("Inline call $+5 / pop eax returns original post-call PC (#217)") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			auto next = a.newLabel();
			a.call(next);
			a.bind(next);
			a.pop(eax);
			a.ret();
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		detour.setIsFollowCallOnFnAddress(false);

		CpuConstraints c;
		c.expectedRegs[UC_X86_REG_EAX] = static_cast<uint32_t>(fx.fnAddr + 5);
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());

		REQUIRE(detour.hook() == true);
		REQUIRE(detour.hasDiagnostic(PLH::Diagnostic::FixedInlineCallToReadSP));
		REQUIRE(detour.unHook() == true);
	}

	SECTION("stdcall retn 8 preserves stack cleanup semantics") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.push(ebp);
			a.mov(ebp, esp);
			a.mov(eax, dword_ptr(ebp, 8));
			a.add(eax, dword_ptr(ebp, 12));
			a.pop(ebp);
			a.ret(8);
		});
		fx.emitCallback(true);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.stackArgs = {100, 234};
		c.expectedSpDelta = 12; // 4-byte return address + 8-byte stdcall args
		c.expectedRegs[UC_X86_REG_EAX] = 334;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}

	SECTION("Callback override without calling trampoline") {
		X86TestFixture fx;
		fx.emitTarget([](Assembler& a) {
			a.mov(eax, 0x1111);
			a.add(eax, 0x2222);
			a.ret();
		});
		fx.emitCallback(false, 0xCAFE1234);

		PLH::x86Detour detour(fx.fnAddr, fx.callbackAddr, fx.trampHolder);
		CpuConstraints c;
		c.expectCallbackHit = true;
		c.expectTrampolineHit = false;
		c.expectedRegs[UC_X86_REG_EAX] = 0xCAFE1234;
		fx.runner.verifyDetourLifecycle(detour, fx.fnAddr, fx.callbackAddr, fx.trampHolder, fx.counterAddr, c, fx.regions());
	}
}
