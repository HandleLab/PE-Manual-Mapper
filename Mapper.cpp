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


/* Getter */

const char* Mapper::GetLastLogMapping() const
{
	return m_szLastLogMapping;
}