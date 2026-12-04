#include "ModuleAnalyzer.h"
#include "ScopedHandle.h"

#include <stdio.h>
#include <stddef.h>


TargetManager::TargetManager()
{
	m_szWinLogError[0] = '\0';
	initFuncPtr();
}

TargetManager::~TargetManager()
{

}

void TargetManager::initFuncPtr()
{
	HMODULE ntdllHandle = GetModuleHandleW(L"ntdll.dll");
	if (ntdllHandle == nullptr)
	{
		return;
	}
	
	m_pNtQueryInformationProcess = reinterpret_cast<PFN_NTQUERYINFORMATIONPROCESS>(GetProcAddress(ntdllHandle, "NtQueryInformationProcess"));
	
	return;
}

/* ADD ERROR texte to return */
std::vector<TargetManager::ProcessData> TargetManager::snapshotProcessList()
{

	ScopedHandle handleSnapShot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL));
	PROCESSENTRY32W procEntry32{0};
	procEntry32.dwSize = sizeof(PROCESSENTRY32W);
	std::vector<ProcessData> processDataList;

	
	if (!handleSnapShot.verifyHandle())
	{
		return processDataList;
	}

	if (!Process32FirstW(handleSnapShot.getHandle(), &procEntry32))
	{
		return processDataList;
	}

	processDataList.reserve(256);

	do
	{
		ProcessData currentProc{0};
		currentProc.PID = procEntry32.th32ProcessID;
		wcscpy_s(currentProc.ProcName, MAX_PATH, procEntry32.szExeFile);

		processDataList.push_back(currentProc);

	} while (Process32NextW(handleSnapShot.getHandle(), &procEntry32));

	return processDataList;
}


/* PEB DUMPER */
bool TargetManager::dumpPebLdrData(DWORD pid, std::vector<std::wstring>& outParam)
{
	/* Sanity Check */
	outParam.clear();

	if (!m_pNtQueryInformationProcess)
	{
		return false;
	}

	/* proc handle obtention */
	ScopedHandle procHandle(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));

	if (!procHandle.verifyHandle())
	{
		swprintf(m_szWinLogError, MAX_PATH, L"The Proc HANDLE is null \r\n");
		return false;
	}

	/* Get ProcessBasicInformation */
	_PROCESS_BASIC_INFORMATION procBasicInfo{ 0 };
	NTSTATUS status = m_pNtQueryInformationProcess(procHandle.getHandle(), ProcessBasicInformation, &procBasicInfo, sizeof(_PROCESS_BASIC_INFORMATION), NULL);

	if (!NT_SUCCESS(status) || procBasicInfo.PebBaseAddress == nullptr)
	{
		return false;
	}

	/* Read PebBaseAddress -> to copy PEB */
	PEB pebTarget{0};
	if (!rawMemReader(procHandle.getHandle(), (LPCVOID)procBasicInfo.PebBaseAddress, &pebTarget, sizeof(pebTarget))) { return false; }
	
	/* Read loaderDataTarget ptr -> to copy PEB_LDR_DATA */
	PEB_LDR_DATA loaderDataTarget{0};
	if (!rawMemReader(procHandle.getHandle(), (LPCVOID)pebTarget.Ldr, &loaderDataTarget, sizeof(PEB_LDR_DATA))) { return false; }

	/* loop to read dll name */

	uintptr_t listHead = (uintptr_t)pebTarget.Ldr + offsetof(PEB_LDR_DATA, InMemoryOrderModuleList);
	uintptr_t currentLink = (uintptr_t)loaderDataTarget.InMemoryOrderModuleList.Flink;
	
	while (currentLink != listHead && currentLink != 0)
	{
		uintptr_t entryAdr = currentLink - offsetof(LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
		LDR_DATA_TABLE_ENTRY dataTableEntry{ 0 };

		if (!rawMemReader(procHandle.getHandle(), (LPCVOID)entryAdr, &dataTableEntry, sizeof(LDR_DATA_TABLE_ENTRY))) { return false; }
		
		if (dataTableEntry.FullDllName.Length > 0 && dataTableEntry.FullDllName.Buffer != nullptr && (dataTableEntry.FullDllName.Length % sizeof(WCHAR)) == 0)
		{
			/* Write DLL name */
			std::wstring dllName;
			SIZE_T stringLenght = (dataTableEntry.FullDllName.Length / sizeof(WCHAR));
			dllName.resize(stringLenght);
			if (!rawMemReader(procHandle.getHandle(), (LPCVOID)dataTableEntry.FullDllName.Buffer, &dllName[0], dataTableEntry.FullDllName.Length)) { return false; }
			outParam.push_back(std::move(dllName));
		}

		/* prepare next init */
		currentLink = (uintptr_t)dataTableEntry.InMemoryOrderLinks.Flink;
	}
	
	return true;
}

/* Getter */

const WCHAR* TargetManager::GetszWinLogError() const
{
	return m_szWinLogError;
}

/* Wrapper */

bool TargetManager::rawMemReader(HANDLE  hProcess, LPCVOID lpBaseAddress, LPVOID  lpBuffer, SIZE_T  BufSize)
{
	SIZE_T byteRead{ 0 };

	if (hProcess == INVALID_HANDLE_VALUE || hProcess == NULL)
	{
		return false;
	}

	if (lpBaseAddress == nullptr || lpBuffer == nullptr || BufSize == 0)
	{
		return false;
	}

	if (!ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, BufSize, &byteRead)) 
	{	
		return false;
	}

	if (byteRead < BufSize)
	{		
		return false;
	}

	return true;
}