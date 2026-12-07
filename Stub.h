#pragma once
#include <Windows.h>

/* Fonction ptr */
using PFN_LoadLibrary = HMODULE(__stdcall*) (LPCSTR);
using PFN_GetProcAdr = FARPROC(__stdcall*) (HMODULE, LPCSTR);
using PFN_DllMain = BOOL(__stdcall*) (HINSTANCE, DWORD, LPVOID);

/* Struct for stub loader */
struct context
{
	PFN_LoadLibrary fLoadLibrary{ nullptr };
	PFN_GetProcAdr fGetProcAdr{ nullptr };
	PFN_DllMain fDllMain{ nullptr };
	LPVOID dllBaseAdr{ nullptr };

};

DWORD __stdcall funcStub(context* contextPtr);

void sentinelleFunc();