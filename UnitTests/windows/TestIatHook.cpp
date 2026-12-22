#include <Catch.hpp>
#include "polyhook2/PE/IatHook.hpp"
#include "polyhook2/Tests/TestEffectTracker.hpp"
#include "polyhook2/Tests/StackCanary.hpp"
#include "polyhook2/PolyHookOsIncludes.hpp"
#include <cstddef>

EffectTracker iatEffectTracker;

TEST_CASE("IAT lookup skips descriptors with missing tables", "[IatHook]") {
	struct Lookup : PLH::IatHook {
		using IatHook::IatHook;
		using IatHook::FindIatThunkInModule;
	};
	struct Image {
		IMAGE_DOS_HEADER dos;
		IMAGE_NT_HEADERS nt;
		IMAGE_IMPORT_DESCRIPTOR imports[3];
		IMAGE_THUNK_DATA names[2];
		IMAGE_THUNK_DATA addresses[2];
		char dll[9] = "test.dll";
		struct {
			WORD hint;
			char name[5] = "Test";
		} symbol;
	} image{};

	image.dos.e_lfanew = offsetof(Image, nt);
	image.nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = offsetof(Image, imports);
	image.names[0].u1.AddressOfData = offsetof(Image, symbol);
	auto& first = image.imports[0];
	first.Name = offsetof(Image, dll);
	first.OriginalFirstThunk = offsetof(Image, names);
	first.FirstThunk = offsetof(Image, addresses);
	image.imports[1] = first;

	Lookup lookup("test.dll", "Test", uint64_t{0}, nullptr, L"");
	auto find = [&] { return lookup.FindIatThunkInModule(&image, "test.dll", "Test"); };
	SECTION("Missing lookup table") {
		first.OriginalFirstThunk = 0;
		CHECK(find() == &image.addresses[0]);
		image.imports[1] = {};
		CHECK(find() == nullptr);
	}
	SECTION("Missing address table") {
		first.FirstThunk = 0;
		CHECK(find() == &image.addresses[0]);
		image.imports[1] = {};
		CHECK(find() == nullptr);
	}
}

typedef DWORD(__stdcall* tGetCurrentThreadId)();
uint64_t oGetCurrentThreadID;

NOINLINE DWORD __stdcall hkGetCurrentThreadId() {
	iatEffectTracker.PeakEffect().trigger();
	return ((tGetCurrentThreadId)oGetCurrentThreadID)();
}

TEST_CASE("Iat Hook Tests", "[IatHook]") {
	SECTION("Verify api thunk is found and hooked") {
		PLH::StackCanary canary;
		volatile DWORD thrdId2 = GetCurrentThreadId();
		UNREFERENCED_PARAMETER(thrdId2);
		PLH::IatHook hook("kernel32.dll", "GetCurrentThreadId", (char*)&hkGetCurrentThreadId, (uint64_t*)&oGetCurrentThreadID, L"");
		REQUIRE(hook.hook());
		
		iatEffectTracker.PushEffect();
		REQUIRE(canary.isStackGood());
		volatile DWORD thrdId = GetCurrentThreadId();
		thrdId++;
		REQUIRE(iatEffectTracker.PopEffect().didExecute());
		REQUIRE(hook.unHook());
	}

	SECTION("Verify api thunk is found and hooked when module explicitly named") {
		PLH::StackCanary canary;
		PLH::IatHook hook("kernel32.dll", "GetCurrentThreadId", (char*)&hkGetCurrentThreadId, (uint64_t*)&oGetCurrentThreadID, L"polyhook_2.exe");
		REQUIRE(hook.hook());

		iatEffectTracker.PushEffect();
		volatile DWORD thrdId = GetCurrentThreadId();
		thrdId++;
		REQUIRE(hook.unHook());
	}
}