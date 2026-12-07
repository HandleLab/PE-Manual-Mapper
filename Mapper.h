#pragma once
#include "Stub.h"
#include "ScopedHandle.h"
#include <vector>
#include <Windows.h>
#include <cstdint>

/* Logic used for the mapping of the PE into an external process */


class Mapper
{
public:
	Mapper();
	~Mapper();

	bool mappingPE(DWORD pid, const std::vector<uint8_t>& rawPeBuff);
	
	/* Getter */
	const char* GetLastLogMapping() const;

private:

	bool mapToTargetProcess(DWORD pid);

	bool baseRelocation();

	bool callStubLoader(DWORD pid);

	std::vector<uint8_t> m_RamPeImage{ 0 };
	
	char m_szLastLogMapping[256];

	LPVOID m_memPageAdr{ nullptr };

};

