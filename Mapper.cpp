#include "Mapper.h"


Mapper::Mapper()
{
	m_szLastLogMapping[0] = '\0';
}

Mapper::~Mapper()
{
}
/* Mapping of the PE / Main Function */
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
		m_RamPeImage.clear();
		return false;
	}
	
	/* ADD Wrapper to clean m_memPageAdr */
	ScopedHandle procHandle(OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, false, pid));
	if (!callStubLoader(pid))
	{
		VirtualFreeEx(procHandle.getHandle(), m_memPageAdr, 0, MEM_RELEASE);
		m_RamPeImage.clear();
		return false;
	}
	
	return true;
}

/* Tools for Mapper::mappingPE */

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
			
			int imgRelBased = IMAGE_REL_BASED_HIGHLOW;

			if constexpr (sizeof(uintptr_t) == 8)
			{
				imgRelBased = IMAGE_REL_BASED_DIR64;
			}

			if ((entry[i] >> 12) != imgRelBased)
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


bool Mapper::callStubLoader(DWORD pid)
{/* Alloc virtual space and call stub loader */

	context structContext;

	ScopedHandle procHandle(OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, false, pid));
	if (!procHandle.verifyHandle())
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "!procHandle.verifyHandle()\r\n");
		return false;
	}

	uintptr_t pFuncStub = (uintptr_t)funcStub;
	uintptr_t pSentinelleFunc = (uintptr_t)sentinelleFunc;

	if (pFuncStub >= pSentinelleFunc)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "pFuncStub >= pSentinelleFunc\r\n");
		return false;
	}

	SIZE_T sizeFuncStub = pSentinelleFunc - pFuncStub;
	HMODULE HandleKernel32 = GetModuleHandleW(L"Kernel32.dll");
	if (HandleKernel32 == nullptr)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "HandleKernel32 == nullptr\r\n");
		return false;
	}
	/* Init Context struct */
	structContext.dllBaseAdr = m_memPageAdr;
	structContext.fLoadLibrary = (PFN_LoadLibrary)GetProcAddress(HandleKernel32, "LoadLibraryA");
	structContext.fGetProcAdr = (PFN_GetProcAdr)GetProcAddress(HandleKernel32, "GetProcAddress");
	if (structContext.fLoadLibrary == nullptr || structContext.fGetProcAdr == nullptr)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "structContext.fLoadLibrary == nullptr || structContext.fGetProcAdr == nullptr\r\n");
		return false;
	}

	IMAGE_DOS_HEADER* pDosHeader = (IMAGE_DOS_HEADER*)m_RamPeImage.data();
	IMAGE_NT_HEADERS* pNtHeader = (IMAGE_NT_HEADERS*)(m_RamPeImage.data() + pDosHeader->e_lfanew);
	
	if (pNtHeader->OptionalHeader.AddressOfEntryPoint > 0)
	{
		structContext.fDllMain = (PFN_DllMain)((uintptr_t)m_memPageAdr + pNtHeader->OptionalHeader.AddressOfEntryPoint);
	}

	/* Alloc memory et write */
	LPVOID contextMemAdr = VirtualAllocEx(procHandle.getHandle(), NULL, sizeof(context), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	
	if (contextMemAdr == nullptr)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "contextMemAdr == nullptr\r\n");
		return false;
	}

	LPVOID stubLdrMemAdr = VirtualAllocEx(procHandle.getHandle(), NULL, sizeFuncStub, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

	if (stubLdrMemAdr == nullptr)
	{
		VirtualFreeEx(procHandle.getHandle(), contextMemAdr, NULL, MEM_RELEASE);
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "stubLdrMemAdr == nullptr\r\n");
		return false;
	}
	/* write + virtual protect */
	SIZE_T nbByteWrite{ 0 };
	if (!WriteProcessMemory(procHandle.getHandle(), contextMemAdr, &structContext, sizeof(context), &nbByteWrite) || nbByteWrite < sizeof(context))
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "!WriteProcessMemory(procHandle.getHandle(), contextMemAdr, &structContext, sizeof(context), &nbByteWrite) || nbByteWrite < sizeof(context)\r\n");
		VirtualFreeEx(procHandle.getHandle(), contextMemAdr, NULL, MEM_RELEASE);
		VirtualFreeEx(procHandle.getHandle(), stubLdrMemAdr, NULL, MEM_RELEASE);
		return false;
	}

	nbByteWrite = 0;
	if (!WriteProcessMemory(procHandle.getHandle(), stubLdrMemAdr, (LPCVOID)funcStub, sizeFuncStub, &nbByteWrite) || nbByteWrite < sizeFuncStub)
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "!WriteProcessMemory(procHandle.getHandle(), stubLdrMemAdr, (LPCVOID)funcStub, sizeFuncStub, &nbByteWrite) || nbByteWrite < sizeFuncStub\r\n");
		VirtualFreeEx(procHandle.getHandle(), contextMemAdr, NULL, MEM_RELEASE);
		VirtualFreeEx(procHandle.getHandle(), stubLdrMemAdr, NULL, MEM_RELEASE);
		return false;
	}

	DWORD oldprotect{ 0 };
	if (!VirtualProtectEx(procHandle.getHandle(), stubLdrMemAdr, sizeFuncStub, PAGE_EXECUTE_READ, &oldprotect))
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "!VirtualProtectEx(procHandle.getHandle(), stubLdrMemAdr, sizeFuncStub, PAGE_EXECUTE_READ, &oldprotect)\r\n");
		VirtualFreeEx(procHandle.getHandle(), contextMemAdr, NULL, MEM_RELEASE);
		VirtualFreeEx(procHandle.getHandle(), stubLdrMemAdr, NULL, MEM_RELEASE);
		return false; 
	}

	ScopedHandle threadHandle(CreateRemoteThread(procHandle.getHandle(), NULL, 0, (LPTHREAD_START_ROUTINE)stubLdrMemAdr, contextMemAdr, 0, NULL));
	if (!threadHandle.verifyHandle())
	{
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "threadHandle.verifyHandle()\r\n");
		VirtualFreeEx(procHandle.getHandle(), contextMemAdr, NULL, MEM_RELEASE);
		VirtualFreeEx(procHandle.getHandle(), stubLdrMemAdr, NULL, MEM_RELEASE);
		return false;
	}

	DWORD timeout = 5000;
	DWORD objectReturn = WaitForSingleObject(threadHandle.getHandle(), timeout);
	
	switch (objectReturn)
	{
	case WAIT_TIMEOUT:
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "WAIT_TIMEOUT\r\n");
		return false;

	case WAIT_FAILED:
		snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "WAIT_FAILED\r\n");
		return false;

	case WAIT_OBJECT_0:
	{
		DWORD threadReturnValue{ 0 };
		VirtualFreeEx(procHandle.getHandle(), contextMemAdr, NULL, MEM_RELEASE);
		VirtualFreeEx(procHandle.getHandle(), stubLdrMemAdr, NULL, MEM_RELEASE);
		
		if (!GetExitCodeThread(threadHandle.getHandle(), &threadReturnValue))
		{
			snprintf(m_szLastLogMapping, sizeof(m_szLastLogMapping), "!GetExitCodeThread(threadHandle.getHandle(), &threadReturnValue)\r\n");
			return false;
		}
		/* ADD function to manage return code */
		break;
	}
	default:
		return false;
	}
		
	return true;
}


/* Getter */

const char* Mapper::GetLastLogMapping() const
{
	return m_szLastLogMapping;
}