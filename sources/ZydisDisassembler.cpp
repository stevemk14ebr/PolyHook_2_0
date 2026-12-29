#include "polyhook2/ZydisDisassembler.hpp"
#include "polyhook2/ErrorLog.hpp"

PLH::ZydisDisassembler::ZydisDisassembler(PLH::Mode mode) : m_decoder(new ZydisDecoder()), m_formatter(new ZydisFormatter()) {
	m_mode = mode;
	if (ZYAN_FAILED(ZydisDecoderInit(m_decoder,
									 (mode == PLH::Mode::x64) ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LONG_COMPAT_32,
									 (mode == PLH::Mode::x64) ? ZYDIS_STACK_WIDTH_64 : ZYDIS_STACK_WIDTH_32))) {
		Log::log("Failed to initialize zydis decoder", ErrorLevel::SEV);
		return;
	}

	if (ZYAN_FAILED(ZydisFormatterInit(m_formatter, ZYDIS_FORMATTER_STYLE_INTEL))) {
		Log::log("Failed to initialize zydis formatter", ErrorLevel::SEV);
		return;
	}

	ZydisFormatterSetProperty(m_formatter, ZYDIS_FORMATTER_PROP_FORCE_SEGMENT, ZYAN_TRUE);
	ZydisFormatterSetProperty(m_formatter, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);
}

PLH::ZydisDisassembler::~ZydisDisassembler() {
	if (m_decoder) {
		delete m_decoder;
		m_decoder = nullptr;
	}

	if (m_formatter) {
		delete m_formatter;
		m_formatter = nullptr;
	}
}

PLH::insts_t PLH::ZydisDisassembler::disassemble(
    uint64_t firstInstruction,
    uint64_t start,
    uint64_t end,
    const MemAccessor& accessor
) {
	insts_t insVec;
//	m_branchMap.clear();

	int64_t size = end - start;
	assert(size > 0);
	if (size <= 0) {
		return insVec;
	}

	// copy potentially remote memory to local buffer
	size_t read = 0;
	auto* buf = new uint8_t[(uint32_t)size];
	if (!accessor.safe_mem_read(firstInstruction, (uint64_t)buf, size, read)) {
		delete[] buf;
		return insVec;
	}
	ZydisDecodedOperand decoded_operands[ZYDIS_MAX_OPERAND_COUNT];
	ZydisDecodedInstruction insInfo;
	uint64_t offset = 0;
	bool endHit = false;
	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(m_decoder, buf + offset, (ZyanUSize) (read - offset), &insInfo, decoded_operands))) {
        Instruction::Displacement displacement = {};
		displacement.Absolute = 0;

		uint64_t address = start + offset;

		std::string opstr;
		if (!getOpStr(&insInfo, decoded_operands, address, &opstr)){
			break;
        }


		Instruction inst(address,
						 displacement,
						 0,
						 false,
						 false,
						 buf + offset,
						 insInfo.length,
						 ZydisMnemonicGetString(insInfo.mnemonic),
						 opstr,
						 m_mode);

		setDisplacementFields(inst, &insInfo, decoded_operands);
		if (endHit && !isPadBytes(inst)) {
			break;
        }

		for (int i = 0; i < insInfo.operand_count; i++) {
			auto op = decoded_operands[i];
			if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.type == ZYDIS_MEMOP_TYPE_MEM && op.mem.disp.has_displacement && op.mem.base == ZYDIS_REGISTER_NONE && op.mem.segment != ZYDIS_REGISTER_DS && inst.isIndirect()) {
				inst.setIndirect(false);
			}
		}

		insVec.push_back(inst);

		// searches instruction vector and updates references
		addToBranchMap(insVec, inst, accessor);
		if (isFuncEnd(inst, start == address)){
			endHit = true;
        }

		offset += insInfo.length;
	}

	delete[] buf;
	return insVec;
}

bool PLH::ZydisDisassembler::isPadding(uint64_t address, uint64_t size, const MemAccessor& accessor, const bool exact) const {
	if (size == 0) {
		return false;
	}

	// For non-exact forward padding, read up to a full x86 instruction past `size` so a multi-byte
	// alignment NOP starting inside [address, address+size) decodes without truncation.
	const uint64_t readLen = exact ? size : (size + 14);
	uint8_t stackBuf[32];
	std::vector<uint8_t> heapBuf;
	uint8_t* data = stackBuf;
	if (readLen > sizeof(stackBuf)) {
		heapBuf.resize(readLen);
		data = heapBuf.data();
	}

	size_t read = 0;
	if (!accessor.safe_mem_read(address, (uint64_t)data, readLen, read) || read < size) {
		return false;
	}

	ZydisDecodedOperand decoded_operands[ZYDIS_MAX_OPERAND_COUNT];
	ZydisDecodedInstruction insInfo;
	uint64_t offset = 0;
	while (offset < size) {
		const uint64_t avail = exact ? (size - offset) : (read - offset);
		if (ZYAN_FAILED(ZydisDecoderDecodeFull(m_decoder, data + offset, (ZyanUSize)avail, &insInfo, decoded_operands))) {
			return false;
		}
		if (insInfo.mnemonic != ZYDIS_MNEMONIC_NOP && insInfo.mnemonic != ZYDIS_MNEMONIC_INT3) {
			return false;
		}
		if (insInfo.length == 0 || (exact && offset + insInfo.length > size)) {
			return false;
		}
		offset += insInfo.length;
	}

	return exact ? (offset == size) : (offset >= size);
}

bool PLH::ZydisDisassembler::getOpStr(ZydisDecodedInstruction* pInstruction, const ZydisDecodedOperand* decoded_operands, uint64_t addr, std::string* pOpStrOut) {
	char buffer[256];
	if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(m_formatter, pInstruction, decoded_operands, pInstruction->operand_count, buffer, sizeof(buffer), addr, ZYAN_NULL))) {
		// remove mnemonic + space (op str is just the right hand side)
		std::string wholeInstStr(buffer);
		*pOpStrOut = wholeInstStr.erase(0, wholeInstStr.find(' ') + 1);
		return true;
	}
	return false;
}

void PLH::ZydisDisassembler::setDisplacementFields(PLH::Instruction& inst, const ZydisDecodedInstruction* zydisInst, const ZydisDecodedOperand* operands) const {
	inst.setBranching(zydisInst->meta.branch_type != ZYDIS_BRANCH_TYPE_NONE);
	inst.setCalling(zydisInst->mnemonic == ZydisMnemonic::ZYDIS_MNEMONIC_CALL);

	for (int i = 0; i < zydisInst->operand_count; i++) {
		const ZydisDecodedOperand* const operand = &operands[i];

		// skip implicit operands (r/w effects)
		if (operand->visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN ||
			operand->visibility == ZYDIS_OPERAND_VISIBILITY_INVALID) {
			continue;
        }

		switch (operand->type) {
			case ZYDIS_OPERAND_TYPE_REGISTER: {
				inst.setRegister(operand->reg.value);
				inst.addOperandType(Instruction::OperandType::Register);
				break;
			}
			case ZYDIS_OPERAND_TYPE_UNUSED:
				break;
			case ZYDIS_OPERAND_TYPE_MEMORY: {
				if (i == 1 && operand->mem.base == ZYDIS_REGISTER_ESP) {
					inst.setReadingSP(true);
					break;
				}

				// Relative to RIP/EIP
				inst.addOperandType(Instruction::OperandType::Displacement);

				if (zydisInst->attributes & ZYDIS_ATTRIB_IS_RELATIVE) {
					inst.setDisplacementOffset(zydisInst->raw.disp.offset);
					inst.setDisplacementSize((uint8_t)(zydisInst->raw.disp.size / 8));
					inst.setRelativeDisplacement(operand->mem.disp.value);
				}

				if ((zydisInst->mnemonic == ZydisMnemonic::ZYDIS_MNEMONIC_JMP && inst.size() >= 2 && inst.getBytes().at(0) == 0xff && inst.getBytes().at(1) == 0x25) ||
					(zydisInst->mnemonic == ZydisMnemonic::ZYDIS_MNEMONIC_CALL && inst.size() >= 2 && inst.getBytes().at(0) == 0xff && inst.getBytes().at(1) == 0x15) ||
					(zydisInst->mnemonic == ZydisMnemonic::ZYDIS_MNEMONIC_CALL && inst.size() >= 3 && inst.getBytes().at(1) == 0xff && inst.getBytes().at(2) == 0x15) ||
					(zydisInst->mnemonic == ZydisMnemonic::ZYDIS_MNEMONIC_JMP && inst.size() >= 3 && inst.getBytes().at(1) == 0xff && inst.getBytes().at(2) == 0x25)
					) {

					// is displacement set earlier already?
					if (!inst.hasDisplacement()) {
						// displacement is absolute on x86 mode
						inst.setDisplacementOffset(zydisInst->raw.disp.offset);
						inst.setAbsoluteDisplacement(zydisInst->raw.disp.value);
					}
					inst.setIndirect(true);
				}

				break;
			}
			case ZYDIS_OPERAND_TYPE_POINTER:
				break;
			case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
				inst.addOperandType(Instruction::OperandType::Immediate);

				// is displacement set earlier already?
				if (!inst.hasDisplacement() && zydisInst->attributes & ZYDIS_ATTRIB_IS_RELATIVE) {
					inst.setDisplacementOffset(zydisInst->raw.imm->offset);
                    inst.setDisplacementSize((uint8_t)(zydisInst->raw.imm->size / 8));
                    inst.setRelativeDisplacement(zydisInst->raw.imm->value.s);
					return;
				}

				inst.setImmediate(zydisInst->raw.imm->value.s);
				inst.setImmediateSize(zydisInst->raw.imm->size / 8);

				break;
			}
		}
	}
}
