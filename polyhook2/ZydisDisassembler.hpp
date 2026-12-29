#ifndef POLYHOOK_2_0_ZYDISDISASSEMBLER_HPP
#define POLYHOOK_2_0_ZYDISDISASSEMBLER_HPP

#include <Zydis/Zydis.h>
#include <Zycore/Status.h>

#include "polyhook2/PolyHookOs.hpp"
#include "polyhook2/Instruction.hpp"
#include "polyhook2/MemAccessor.hpp"

namespace PLH {
typedef std::unordered_map<uint64_t, insts_t> branch_map_t;

class ZydisDisassembler {
public:
	explicit ZydisDisassembler(PLH::Mode mode);

	virtual ~ZydisDisassembler();

	std::vector<PLH::Instruction> disassemble(uint64_t firstInstruction, uint64_t start, uint64_t end, const MemAccessor& accessor);

    // TODO: Move to accessor
	static void writeEncoding(const PLH::insts_t& instructions, const MemAccessor& accessor) {
		for (const auto& inst : instructions)
			writeEncoding(inst, accessor);
	}

	/**Write the raw bytes of the given instruction into the memory specified by the
	* instruction's address. If the address value of the instruction has been changed
	* since the time it was decoded this will copy the instruction to a new memory address.
	* This will not automatically do any code relocation, all relocation logic should
	* first modify the byte array, and then call write encoding, proper order to relocate
	* an instruction should be disasm instructions -> set relative/absolute displacement() ->
	**/
	static void writeEncoding(const Instruction& instruction, const MemAccessor& accessor) {
		assert(instruction.size() <= instruction.getBytes().size());
		accessor.mem_copy(instruction.getAddress(), (uint64_t)&instruction.getBytes()[0], instruction.size());
	}

	static bool isConditionalJump(const PLH::Instruction& instruction) {
		// http://unixwiz.net/techtips/x86-jumps.html
		if (instruction.size() < 1)
			return false;

		std::vector<uint8_t> bytes = instruction.getBytes();
		if (bytes[0] == 0x0F && instruction.size() > 1) {
			if (bytes[1] >= 0x80 && bytes[1] <= 0x8F)
				return true;
		}

		if (bytes[0] >= 0x70 && bytes[0] <= 0x7F)
			return true;

		if (bytes[0] == 0xE3)
			return true;

		return false;
	}

	static bool isFuncEnd(const PLH::Instruction& instruction, const bool firstFunc = false) {
		std::string mnemonic = instruction.getMnemonic();
		auto bytes = instruction.getBytes();
		return (instruction.size() == 1 && bytes[0] == 0xCC) ||
			(instruction.size() >= 2 && bytes[0] == 0xf3 && bytes[1] == 0xc3) || // rep ret
			(instruction.size() >= 2 && bytes[0] == 0xf2 && bytes[1] == 0xc3) || // bnd ret for Intel mpx
            (mnemonic == "jmp" && !firstFunc) || // Jump to translation
			mnemonic == "ret" || mnemonic.find("iret") == 0;
	}

	enum class PadKind : uint8_t {
		NopOnly,
		NopOrInt3,
	};

	static bool isPadBytes(const PLH::Instruction& instruction, const PadKind kind = PadKind::NopOnly) {
		// supports multi-byte nops
		if (instruction.getMnemonic() == "nop") {
			return true;
		}
		return kind == PadKind::NopOrInt3 && instruction.size() == 1 && instruction.getBytes()[0] == 0xCC;
	}

	/**Returns true if [address, address+size) consists only of padding matching `kind`.
	 * When `exact` is false, the final padding instruction may extend past address+size.**/
	bool isPadBytes(uint64_t address, uint64_t size, const MemAccessor& accessor,
		PadKind kind = PadKind::NopOnly, bool exact = true) const;

	const branch_map_t& getBranchMap() const {
		return m_branchMap;
	}

	void addToBranchMap(PLH::insts_t& insVec, const PLH::Instruction& inst, const MemAccessor& accessor)
	{
		if (inst.isBranching()) {
			// search back, check if new instruction points to older ones (one to one)
			auto destInst = std::find_if(insVec.begin(), insVec.end(), [&](const Instruction& oldIns) {
				return oldIns.getAddress() == inst.getDestination(accessor);
			});

			if (destInst != insVec.end()) {
				updateBranchMap(destInst->getAddress(), inst);
			}
		}

		// search forward, check if old instructions now point to new one (many to one possible)
		for (const Instruction& oldInst : insVec) {
			if (oldInst.isBranching() && oldInst.hasDisplacement() && oldInst.getDestination(accessor) == inst.getAddress()) {
				updateBranchMap(inst.getAddress(), oldInst);
			}
		}
	}

	void addToBranchMap(PLH::insts_t& insVec, const PLH::Instruction& inst)
	{
		MemAccessor defaultAccessor;
		addToBranchMap(insVec, inst, defaultAccessor);
	}

	inline Mode getMode() const {
		return m_mode;
	}
protected:

	bool getOpStr(ZydisDecodedInstruction* pInstruction, const ZydisDecodedOperand* decoded_operands, uint64_t addr, std::string* pOpStrOut);

	void setDisplacementFields(PLH::Instruction& inst, const ZydisDecodedInstruction* zydisInst, const ZydisDecodedOperand* operands) const;

	typename branch_map_t::mapped_type& updateBranchMap(uint64_t key, const Instruction& new_val) {
		auto it = m_branchMap.find(key);
		if (it != m_branchMap.end()) {
			it->second.push_back(new_val);
		} else {
			branch_map_t::mapped_type s;
			s.push_back(new_val);
			m_branchMap.emplace(key, s);
			return m_branchMap.at(key);
		}
		return it->second;
	}

	ZydisDecoder* m_decoder;
	ZydisFormatter* m_formatter;

	Mode          m_mode;

	/* key = address of instruction pointed at (dest of jump). Value = set of unique instruction branching to dest
	   Must only hold entries from the last segment disassembled. I.E clear every new call to disassemble
	*/
	branch_map_t m_branchMap;
};
}

#endif
