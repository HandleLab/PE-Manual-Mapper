#pragma once
#include <Windows.h>
#include <stdio.h>
#include <vector>
#include <cstdint>

/* Responsible for the parsing of the physical file to mappe */

class PEParser
{
public:
	PEParser();
	~PEParser();

	bool openFile(HWND hDlg);
	bool getPeHeader(const char* lpFileName);
	bool peFileToRawBuff(const char* lpFileName);
	

	/* Getter */
	const char* GetLastLog() const;
	const char* GetSzFilePath() const;
	const std::vector<uint8_t>& GetRawPEBuff() const;

private:
	
	OPENFILENAMEA m_fileInfo;
	
	IMAGE_DOS_HEADER m_DOSHeader;
	IMAGE_NT_HEADERS m_NTHeader;

	char m_szFilePath[MAX_PATH];
	char m_szLastLog[256];

	std::vector<uint8_t> m_rawPeBuff;
};

