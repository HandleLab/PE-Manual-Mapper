#include "PEParser.h"
#include "ScopedHandle.h"


PEParser::PEParser()
{
	ZeroMemory(&m_fileInfo, sizeof(OPENFILENAMEA));
	ZeroMemory(&m_DOSHeader, sizeof(IMAGE_DOS_HEADER));
	ZeroMemory(&m_NTHeader, sizeof(IMAGE_NT_HEADERS));

	m_szFilePath[0] = '\0';
	m_szLastLog[0] = '\0';
}

PEParser::~PEParser()
{

}


bool PEParser::openFile(HWND hDlg)
{
	// init of OPENFILENAMEA struct 

	m_fileInfo.lStructSize = sizeof(OPENFILENAMEA);
	m_fileInfo.hwndOwner = hDlg;
	m_fileInfo.lpstrFilter = "Fichiers DLL (*.dll)\0*.dll\0\0";
	m_fileInfo.lpstrCustomFilter = NULL;
	m_fileInfo.lpstrFile = m_szFilePath;
	m_fileInfo.nMaxFile = MAX_PATH;
	m_fileInfo.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

	if (GetOpenFileNameA(&m_fileInfo)) { return true; }

	return false;
}


/* Parsing PE copy in memory */
bool PEParser::peFileToRawBuff(const char* lpFileName)
{
	m_rawPeBuff.clear();
	
	/* Open file + get is size */
	ScopedHandle openedFile(CreateFileA(lpFileName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL));
	if (!openedFile.verifyHandle())
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : INVALID_HANDLE_VALUE open file\r\n");
		return false;
	}
	
	LARGE_INTEGER fileSize{ 0 };
	if (!GetFileSizeEx(openedFile.getHandle(), &fileSize)) { return false; }

	if (fileSize.QuadPart < (LONGLONG)sizeof(IMAGE_DOS_HEADER) || fileSize.QuadPart >(LONGLONG)MAXDWORD)
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : INVALID PE SIZE\r\n");
		return false;
	}

	DWORD fileSizeD = (DWORD)fileSize.QuadPart;
	m_rawPeBuff.resize(fileSizeD);

	DWORD byteRead{ 0 };
	if (!ReadFile(openedFile.getHandle(), m_rawPeBuff.data(), fileSizeD, &byteRead, NULL) || byteRead != fileSizeD)
	{
		m_rawPeBuff.clear();
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : copy pe to raw Buffer\r\n");
		return false;
	}


	/* testing PE corruption */
	PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)m_rawPeBuff.data();

	if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) 
	{
		m_rawPeBuff.clear();
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : invalid IMAGE_DOS_SIGNATURE\r\n");
		return false;
	}

	if (pDosHeader->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || m_rawPeBuff.size() < ((size_t)pDosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS)))
	{
		m_rawPeBuff.clear();
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : PE Truncation\r\n");
		return false;
	}
	
	PIMAGE_NT_HEADERS pNtHeader = (PIMAGE_NT_HEADERS)(m_rawPeBuff.data() + pDosHeader->e_lfanew);

	if (pNtHeader->Signature != IMAGE_NT_SIGNATURE || pNtHeader->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC)
	{
		m_rawPeBuff.clear();
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : invalid IMAGE_NT_SIGNATURE or architectur not compatible \r\n");
		return false;
	}

	snprintf(m_szLastLog, sizeof(m_szLastLog), "SUCCESS: PE Header parsed.\r\nMagic: 0x%X\r\nSizeOfImage: 0x%08X\r\nEntryPoint: 0x%08X\r\n",
		pDosHeader->e_magic, pNtHeader->OptionalHeader.SizeOfImage, pNtHeader->OptionalHeader.AddressOfEntryPoint);
	
	return true;
}


/* Getter */

const char* PEParser::GetLastLog() const
{
	return m_szLastLog;
}

const char* PEParser::GetSzFilePath() const
{
	return m_szFilePath;
}

const std::vector<uint8_t>& PEParser::GetRawPEBuff() const
{
	return m_rawPeBuff;
}
