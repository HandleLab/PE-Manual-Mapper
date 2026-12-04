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

/* Parsing of PE X64 no memory copy */
bool PEParser::getPeHeader(const char* lpFileName)
{

	ScopedHandle openedFile(CreateFileA(lpFileName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL));

	if (!openedFile.verifyHandle())
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : INVALID_HANDLE_VALUE\r\n");
		return false;
	}

	// copying IMAGE_DOS_HEADER
	DWORD byteRead{ 0 };
	if (!ReadFile(openedFile.getHandle(), &m_DOSHeader, sizeof(IMAGE_DOS_HEADER), &byteRead, NULL) || byteRead < sizeof(IMAGE_DOS_HEADER))
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : copying IMAGE_DOS_HEADER\r\n");
		return false;
	}

	byteRead = 0;

	if (m_DOSHeader.e_magic != IMAGE_DOS_SIGNATURE)
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : e_magic\r\n");
		return false;
	}

	// adjusting handle cursor
	if (SetFilePointer(openedFile.getHandle(), m_DOSHeader.e_lfanew, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER)
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : INVALID_SET_FILE_POINTER\r\n");
		return false;
	}

	// copying IMAGE_NT_HEADERS
	if (!ReadFile(openedFile.getHandle(), &m_NTHeader, sizeof(IMAGE_NT_HEADERS), &byteRead, NULL) || byteRead < sizeof(IMAGE_NT_HEADERS))
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : copying IMAGE_NT_HEADERS\r\n");
		return false;
	}
	

	if (m_NTHeader.Signature != IMAGE_NT_SIGNATURE)
	{
		snprintf(m_szLastLog, sizeof(m_szLastLog), "Error : IMAGE_NT_HEADERS wrong signature\r\n");
		return false;
	}

	snprintf(m_szLastLog, sizeof(m_szLastLog), "SUCCESS: PE Header parsed.\r\nMagic: 0x%X\r\nSizeOfImage: 0x%08X\r\nEntryPoint: 0x%08X\r\n", 
												m_DOSHeader.e_magic, m_NTHeader.OptionalHeader.SizeOfImage, m_NTHeader.OptionalHeader.AddressOfEntryPoint);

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

/* Parsing PE x86 copy in memory */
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