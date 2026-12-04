#pragma once

#include <Windows.h>

class ScopedHandle
{
public:
	
	explicit ScopedHandle(HANDLE hdl);
	ScopedHandle(const ScopedHandle&) = delete;

	~ScopedHandle();
	ScopedHandle& operator=(const ScopedHandle&) = delete;

	/* Getter */
	HANDLE getHandle() const;

	/* Method */
	bool verifyHandle() const;

private:

	HANDLE m_handle{ NULL };
};

inline ScopedHandle::ScopedHandle(HANDLE hdl)
{
	m_handle = hdl;
}

inline ScopedHandle::~ScopedHandle()
{
	if (verifyHandle())
	{
		CloseHandle(m_handle);
	}
}

inline  HANDLE ScopedHandle::getHandle() const
{
	return m_handle;
}

inline bool ScopedHandle::verifyHandle() const
{
	if (m_handle != NULL && m_handle != INVALID_HANDLE_VALUE)
	{
		return true;
	}

	return false;
}