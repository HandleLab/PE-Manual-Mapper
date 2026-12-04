#include "WndProc.h"
#include "resource.h"
#include "PEParser.h"
#include "ModuleAnalyzer.h"
#include "Mapper.h"

#include <commctrl.h>



/* Main Window */

INT_PTR CALLBACK WndProc(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message)
    {
    case WM_INITDIALOG:
    
        return (INT_PTR)TRUE;

    case WM_COMMAND:
    {
        int wmId = LOWORD(wParam);
        static ProcessInfo procData{ 0 };
        static PEParser HeaderParser;

        if (wmId == IDCANCEL)
        {
            EndDialog(hDlg, LOWORD(wParam)); 
            return (INT_PTR)TRUE;
        }

        if (wmId == IDC_BTN_OPEN_FILE)
        {
            

            if (HeaderParser.openFile(hDlg))
            {
              SetDlgItemTextA(hDlg, IDC_DLL_PATH, HeaderParser.GetSzFilePath());
              HeaderParser.peFileToRawBuff(HeaderParser.GetSzFilePath());
              SetDlgItemTextA(hDlg, IDC_PEHEADER_INFO, HeaderParser.GetLastLog());
            }
        }
        
        if (wmId == IDC_BTN_OPEN_PROC_DIAL)
        {
            
            DialogBoxParamA(GetModuleHandle(NULL), MAKEINTRESOURCEA(IDD_DIALOG_PROC_SELEC), hDlg, ProcListWndProc, (LPARAM)&procData);
            SetDlgItemTextW(hDlg, IDC_PROC_NAME, procData.procName);
                
            WCHAR msgProcDataBuffer[MAX_PATH];
            swprintf(msgProcDataBuffer, MAX_PATH, L"Proc slected : %ws | PID : %lu \r\n", procData.procName, procData.PID);
            HWND hConsole = GetDlgItem(hDlg, IDC_PEHEADER_INFO);
            int textLength = GetWindowTextLengthW(hConsole);
            SendMessageW(hConsole, EM_SETSEL, (WPARAM)textLength, (LPARAM)textLength);
            SendMessageW(hConsole, EM_REPLACESEL, FALSE, (LPARAM)msgProcDataBuffer);
        }

        if (procData.PID != 0)
        {
            if (wmId == IDC_BTN_INJECT)
            {
                
                TargetManager execCheck;
                std::vector<std::wstring> listDLL;
                execCheck.dumpPebLdrData(procData.PID, listDLL);

                HWND hConsole = GetDlgItem(hDlg, IDC_PEHEADER_INFO);
                WCHAR msgDLLNmbr[MAX_PATH];
                swprintf(msgDLLNmbr, MAX_PATH, L"DLL loaded in proc %ws | %zu \r\n", procData.procName, (listDLL.empty() ? 0 : listDLL.size() - 1));
                int textLength = GetWindowTextLengthW(hConsole);
                SendMessageW(hConsole, EM_SETSEL, (WPARAM)textLength, (LPARAM)textLength);
                SendMessageW(hConsole, EM_REPLACESEL, FALSE, (LPARAM)msgDLLNmbr);

                Mapper injectedDll;
                injectedDll.mappingPE(procData.PID, HeaderParser.GetRawPEBuff());
                textLength = GetWindowTextLengthA(hConsole);
                SendMessageA(hConsole, EM_SETSEL, (WPARAM)textLength, (LPARAM)textLength);
                SendMessageA(hConsole, EM_REPLACESEL, FALSE, (LPARAM)injectedDll.GetLastLogMapping());
                

            }
        }
    }
    break;
    }

    return (INT_PTR)FALSE;
}


/* Proc List child window */
INT_PTR CALLBACK ProcListWndProc(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message)
    {
    case WM_INITDIALOG:
    {
        ProcessInfo* openProcData = (ProcessInfo*) lParam;
        SetWindowLongPtr(hDlg, DWLP_USER, (LONG_PTR)openProcData);

        HWND hList = GetDlgItem(hDlg, IDC_LIST_PROC);

        LVCOLUMNW lvc;
        ZeroMemory(&lvc, sizeof(LVCOLUMNW));
        lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        // column 0 PROC NAME
        lvc.cx = 180;
        lvc.pszText = (LPWSTR)L"Process Name";
        ListView_InsertColumn(hList, 0, &lvc);
        // column 1 PID
        lvc.cx = 70;
        lvc.pszText = (LPWSTR)L"PID";
        ListView_InsertColumn(hList, 1, &lvc);

        /* init of process List */ 
        const auto processList = TargetManager::snapshotProcessList();

        if (processList.empty())
        {
            /* ADD ERROR on process list generation */
        }

        for (size_t i = 0; i < processList.size(); i++)
        {
            const auto& currentItem = processList[i];
            LVITEMW lvItem;
            ZeroMemory(&lvItem, sizeof(LVITEMW));
            lvItem.mask = LVIF_TEXT;
            lvItem.iItem = (int)i;
            lvItem.iSubItem = 0;
            lvItem.pszText = (LPWSTR)currentItem.ProcName;
            ListView_InsertItem(hList, &lvItem);
            WCHAR pidBuffer[32];
            swprintf(pidBuffer, 32, L"%lu", currentItem.PID);
            ListView_SetItemText(hList, (int)i, 1, pidBuffer);
        }
    }
    return (INT_PTR)TRUE;

    case WM_COMMAND:
    {
        int wmId = LOWORD(wParam);

        if (wmId == IDCANCEL || wmId == IDC_CANCEL_PROC)
        {
            EndDialog(hDlg, LOWORD(wParam));
            return (INT_PTR)TRUE;
        }

        if (wmId == IDC_BTN_OPEN_PROC)
        {
            ProcessInfo* openProcData = (ProcessInfo*)GetWindowLongPtr(hDlg, DWLP_USER);
            if (openProcData != nullptr)
            {
                HWND hList = GetDlgItem(hDlg, IDC_LIST_PROC);

                int iSelected = ListView_GetNextItem(hList, -1, LVNI_SELECTED);

                if (iSelected != -1)
                {
                    ListView_GetItemText(hList, iSelected, 0, openProcData->procName, MAX_PATH);

                    WCHAR tempPid[32] = { 0 };
                    ListView_GetItemText(hList, iSelected, 1, tempPid, 32);
                    openProcData->PID = wcstoul(tempPid, nullptr, 10);
                    
                }
            }

            EndDialog(hDlg, LOWORD(wParam));
            return (INT_PTR)TRUE;
            
        }
    }

    }

    return (INT_PTR)FALSE;
}