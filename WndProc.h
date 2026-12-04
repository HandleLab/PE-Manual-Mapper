#pragma once
#include <Windows.h>


struct ProcessInfo {
    DWORD PID;
    WCHAR procName[MAX_PATH];
};

INT_PTR CALLBACK ProcListWndProc(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam);

INT_PTR CALLBACK WndProc(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam);
