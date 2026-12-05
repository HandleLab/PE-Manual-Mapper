#include "Mapper.h"
#include "ScopedHandle.h"

Mapper::Mapper()
{
	m_szLastLogMapping[0] = '\0';
}

Mapper::~Mapper()
{
}
/* Mapping of the PE */
bool Mapper::mappingPE(DWORD pid, const std::vector<uint8_t>& rawPeBuff)
{
	m_RamPeImage.clear();
	m_memPageAdr = nullptr;

	if (pid == 0 || rawPeBuff.empty())
	{
		return false;
	}

	if (rawPeBuff.size() < sizeof(IMAGE_DOS_HEADER))
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "Error : rawPeBuff.size() < sizeof(IMAGE_DOS_HEADER)\r\n");
		return false;
	}

	const IMAGE_DOS_HEADER* pDosHeader = (IMAGE_DOS_HEADER*)rawPeBuff.data();
	
	if (pDosHeader->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || rawPeBuff.size() < ((size_t)pDosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS)))
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "Error : pDosHeader->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || rawPeBuff.size() < ((size_t)pDosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS))\r\n");
		return false;
	}

	const IMAGE_NT_HEADERS* pNtHeader = (IMAGE_NT_HEADERS*)(rawPeBuff.data() + pDosHeader->e_lfanew);

	if (pNtHeader->OptionalHeader.SizeOfImage < pNtHeader->OptionalHeader.SizeOfHeaders || rawPeBuff.size() < pNtHeader->OptionalHeader.SizeOfHeaders)
	{
		m_RamPeImage.clear();
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "Error : pNtHeader->OptionalHeader.SizeOfImage < pNtHeader->OptionalHeader.SizeOfHeaders || rawPeBuff.size() < pNtHeader->OptionalHeader.SizeOfHeaders\r\n");
		return false;
	}

	m_RamPeImage.resize(pNtHeader->OptionalHeader.SizeOfImage);
	memcpy(m_RamPeImage.data(), rawPeBuff.data(), pNtHeader->OptionalHeader.SizeOfHeaders);

	const IMAGE_SECTION_HEADER* pSectionHeader = IMAGE_FIRST_SECTION(pNtHeader);
	const size_t sizeSectionTable = ((const uint8_t*)pSectionHeader - rawPeBuff.data()) + (pNtHeader->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));
	
	if (rawPeBuff.size() < sizeSectionTable)
	{
		m_RamPeImage.clear();
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "Error : rawPeBuff.size() < sizeSectionTable\r\n");
		return false;
	}

	/* Copy of section at ram offset */
	for (size_t i = 0; i < pNtHeader->FileHeader.NumberOfSections; i++)
	{
		DWORD rvaAdr = pSectionHeader[i].VirtualAddress;
		DWORD rawDataOffset = pSectionHeader[i].PointerToRawData;
		DWORD sizeRawData = pSectionHeader[i].SizeOfRawData;
		DWORD virtualSize = pSectionHeader[i].Misc.VirtualSize;
		
		if (sizeRawData == 0 )
		{
			if ((uint64_t)rvaAdr + virtualSize > m_RamPeImage.size())
			{
				m_RamPeImage.clear();
				snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "Error : (uint64_t)(rvaAdr + virtualSize) > m_RamPeImage.size()\r\n");
				return false;
			}
			continue;
		}

		size_t byteWrite = sizeRawData;

		if (virtualSize > 0 && virtualSize < sizeRawData)
		{
			byteWrite = virtualSize;
		}
		
		if ((uint64_t)rawDataOffset + byteWrite > rawPeBuff.size() || (uint64_t)rvaAdr + byteWrite > m_RamPeImage.size())
		{
			m_RamPeImage.clear();
			snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "Error : (uint64_t)rawDataOffset + byteWrite > rawPeBuff.size() || (uint64_t)(rvaAdr + byteWrite) > m_RamPeImage.size()\r\n");
			return false;
		}

		const uint8_t* src = rawPeBuff.data() + rawDataOffset;
		uint8_t* dst = m_RamPeImage.data() + rvaAdr;

		memcpy(dst, src, byteWrite);
	}

	if (!mapToTargetProcess(pid))
	{
		return false;
	}
	
	return true;
}


bool Mapper::mapToTargetProcess(DWORD pid)
{
	ScopedHandle procHandle(OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, false, pid));
	if (procHandle.getHandle() == NULL) 
	{ 
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "mapToTargetProcess :: procHandle.getHandle() == NULL\r\n"); 
		m_RamPeImage.clear(); 
		return false; 
	}
	
	m_memPageAdr = VirtualAllocEx(procHandle.getHandle(), NULL, m_RamPeImage.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (m_memPageAdr == nullptr) 
	{ 
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "mapToTargetProcess :: m_memPageAdr == NULL\r\n");
		m_RamPeImage.clear(); 
		return false; 
	}

	if (!baseRelocation()) 
	{ 
		VirtualFreeEx(procHandle.getHandle(), m_memPageAdr, 0, MEM_RELEASE);
		m_RamPeImage.clear();
		m_memPageAdr = nullptr;
		return false;
	}
	
	SIZE_T nbByteWrite{ 0 };
	if (!WriteProcessMemory(procHandle.getHandle(), m_memPageAdr, m_RamPeImage.data(), m_RamPeImage.size(), &nbByteWrite) || nbByteWrite < m_RamPeImage.size()) 
	{	
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "mapToTargetProcess :: !WriteProcessMemory || nbByteWrite < m_RamPeImage.size()\r\n");
		VirtualFreeEx(procHandle.getHandle(), m_memPageAdr, 0, MEM_RELEASE);
		m_RamPeImage.clear();
		m_memPageAdr = nullptr;
		return false;
	}
	
	snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "m_memPageAdr :  %p\r\n", m_memPageAdr);
	return true;
}


bool Mapper::baseRelocation()
{
	const IMAGE_DOS_HEADER* pDosHeader = (IMAGE_DOS_HEADER*)m_RamPeImage.data();
	const IMAGE_NT_HEADERS* pNtHeader = (IMAGE_NT_HEADERS*)(m_RamPeImage.data() + pDosHeader->e_lfanew);
	uintptr_t delta = (uintptr_t)m_memPageAdr - pNtHeader->OptionalHeader.ImageBase;

	if (delta == 0)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "baseRelocation :: delta == 0\r\n");
		return true;
	}

	if (IMAGE_DIRECTORY_ENTRY_BASERELOC >= pNtHeader->OptionalHeader.NumberOfRvaAndSizes)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "baseRelocation :: IMAGE_DIRECTORY_ENTRY_BASERELOC >= pNtHeader->OptionalHeader.NumberOfRvaAndSizes\r\n");
		return false;
	}

	DWORD sizeBaseReloc = pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
	DWORD rvaBaseReloc = pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;

	if ((rvaBaseReloc == 0 || sizeBaseReloc == 0))
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "(rvaBaseReloc == 0 || sizeBaseReloc == 0)\r\n");
		return false;
	}

	if ((uint64_t)rvaBaseReloc + (uint64_t)sizeBaseReloc > (uint64_t)m_RamPeImage.size() || sizeof(IMAGE_BASE_RELOCATION) > (size_t)sizeBaseReloc)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "baseRelocation ::(uint64_t)rvaBaseReloc + (uint64_t)sizeBaseReloc > (uint64_t)m_RamPeImage.size() || sizeof(IMAGE_BASE_RELOCATION) > (size_t)sizeBaseReloc\r\n");
		return false;
	}

	DWORD SizeOfBlockTotal{ 0 };

	while ((uint64_t)SizeOfBlockTotal + (uint64_t)sizeof(IMAGE_BASE_RELOCATION) <= (uint64_t)sizeBaseReloc)
	{
		uint8_t* curBlock = m_RamPeImage.data() + rvaBaseReloc + SizeOfBlockTotal;
		const IMAGE_BASE_RELOCATION* curImgBlock = (IMAGE_BASE_RELOCATION*)curBlock;
		
		if (curImgBlock->VirtualAddress == 0 && curImgBlock->SizeOfBlock == 0)
		{
			break;
		}

		if (curImgBlock->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
		{
			snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "curImgBlock->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)\r\n");
			return false;
		}

		if ((uint64_t)curImgBlock->SizeOfBlock + (uint64_t)SizeOfBlockTotal > (uint64_t)sizeBaseReloc)
		{
			snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "(uint64_t)curImgBlock->SizeOfBlock + (uint64_t)SizeOfBlockTotal > (uint64_t)sizeBaseReloc\r\n");
			return false;
		}

		DWORD nbEntry = (curImgBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
		uint8_t* pEntry = curBlock + sizeof(IMAGE_BASE_RELOCATION);
		const uint16_t* entry = (uint16_t*)pEntry;

		for (size_t i = 0; i < nbEntry; i++)
		{
			if ((entry[i] >> 12) == IMAGE_REL_BASED_ABSOLUTE)
			{
				continue;
			}
			
			if ((entry[i] >> 12) != IMAGE_REL_BASED_HIGHLOW)
			{
				snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "(entry[i] >> 12) != IMAGE_REL_BASED_HIGHLOW\r\n");
				return false;
			}

			DWORD offset = entry[i] & 0x0FFF;
			uint64_t targetRVA = (uint64_t)offset + (uint64_t)curImgBlock->VirtualAddress;
			
			if ((uint64_t)targetRVA + sizeof(uintptr_t) > m_RamPeImage.size())
			{
				snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "(uint64_t)targetRVA + sizeof(uintptr_t) > m_RamPeImage.size()\r\n");
				return false;
			}

			uintptr_t oldVa{0};
			memcpy(&oldVa, (m_RamPeImage.data() + targetRVA), sizeof(uintptr_t));
			uintptr_t newVA = oldVa + delta;
			memcpy((m_RamPeImage.data() + targetRVA), &newVA, sizeof(uintptr_t));

		}


		SizeOfBlockTotal += curImgBlock->SizeOfBlock;
	}

	return true;
}


/* Getter */

const char* Mapper::GetLastLogMapping() const
{
	return m_szLastLogMapping;
}