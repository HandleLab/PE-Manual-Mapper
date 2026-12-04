#pragma once
#include <Windows.h>
#include <tlhelp32.h>
#include <vector>
#include <winternl.h>
#include <string>

class TargetManager
{

	struct ProcessData
	{
		DWORD PID;
		WCHAR ProcName[MAX_PATH];
	};

public:

	TargetManager();
	~TargetManager();

	/* Memory management function */
	static std::vector<TargetManager::ProcessData> snapshotProcessList();
	bool dumpPebLdrData(DWORD pid, std::vector<std::wstring>& outParam);
	
	/* Getter */
	
	const WCHAR* GetszWinLogError() const;

private:

	WCHAR m_szWinLogError[MAX_PATH];

	/* wrapper */
	static bool rawMemReader(HANDLE  hProcess, LPCVOID lpBaseAddress, LPVOID  lpBuffer, SIZE_T  BufSize);

	/* Function signature ntdll */
	using PFN_NTQUERYINFORMATIONPROCESS = NTSTATUS (NTAPI*) (HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
	
	/* Function ptr */
	PFN_NTQUERYINFORMATIONPROCESS m_pNtQueryInformationProcess{ nullptr };
	
	/* init */
	void initFuncPtr();
};

