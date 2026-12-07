#include "Stub.h"
#include <cstdint>


DWORD __stdcall funcStub(context* contextPtr)
{
	if (contextPtr == nullptr || contextPtr->dllBaseAdr == nullptr || contextPtr->fGetProcAdr == nullptr || contextPtr->fLoadLibrary == nullptr)
	{
		return 1;
	}

	BYTE* const pDllBase = (BYTE*)contextPtr->dllBaseAdr;
	const IMAGE_DOS_HEADER* pDosHeader = (IMAGE_DOS_HEADER*)pDllBase;
	const IMAGE_NT_HEADERS* pNtHeader = (IMAGE_NT_HEADERS*)(pDllBase + pDosHeader->e_lfanew);

	const DWORD ImportDirRVA = pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	const DWORD sizeImportDir = pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;

	if (ImportDirRVA > 0 && sizeImportDir > 0)
	{
		/* Parsing de IMAGE_DIRECTORY_ENTRY_IMPORT */

		IMAGE_IMPORT_DESCRIPTOR* pImgImportDesc = (IMAGE_IMPORT_DESCRIPTOR*)(pDllBase + ImportDirRVA);


		while (pImgImportDesc->Name != 0 && pImgImportDesc->FirstThunk != 0)
		{

			IMAGE_THUNK_DATA* pOriginalThunk{ nullptr };
			IMAGE_THUNK_DATA* pFirstThunk = (IMAGE_THUNK_DATA*)(pDllBase + pImgImportDesc->FirstThunk);
			
			if (pImgImportDesc->OriginalFirstThunk != 0)
			{
				pOriginalThunk = (IMAGE_THUNK_DATA*)(pDllBase + pImgImportDesc->OriginalFirstThunk);
			}
			else
			{
				pOriginalThunk = pFirstThunk;
			}

			LPCSTR pDllName = (LPCSTR)(pDllBase + pImgImportDesc->Name);
			HMODULE importDllBase = contextPtr->fLoadLibrary(pDllName);
			if (importDllBase == nullptr) { return 2; }
			
			while (pOriginalThunk->u1.AddressOfData != 0)
			{
				FARPROC funcAdr{ nullptr };

				if (IMAGE_SNAP_BY_ORDINAL(pOriginalThunk->u1.Ordinal))
				{/* pOriginalThunk->u1.Ordinal MSB == 1 */
					LPCSTR ordinale = (LPCSTR)IMAGE_ORDINAL(pOriginalThunk->u1.Ordinal);
					funcAdr = contextPtr->fGetProcAdr(importDllBase, ordinale);
				}
				else
				{/* pOriginalThunk->u1.Ordinal MSB == 0 */
					const IMAGE_IMPORT_BY_NAME* pImgImportName = (IMAGE_IMPORT_BY_NAME*)(pDllBase + pOriginalThunk->u1.AddressOfData);
					LPCSTR funcName = (LPCSTR)pImgImportName->Name;
					funcAdr = contextPtr->fGetProcAdr(importDllBase, funcName);
				}

				if (funcAdr == nullptr) { return 3; }
				pFirstThunk->u1.Function = (uintptr_t)funcAdr;
				
				++pOriginalThunk;
				++pFirstThunk;

			}

			++pImgImportDesc;
		}
		
	}
	
	if (contextPtr->fDllMain != nullptr) /* check AddressOfEntryPoint */
	{
		if (!contextPtr->fDllMain((HINSTANCE)pDllBase, DLL_PROCESS_ATTACH, nullptr)) { return 4; }
	}

	/* Retrun value == 0 scucess */
	return 0;
}

void sentinelleFunc()
{

}