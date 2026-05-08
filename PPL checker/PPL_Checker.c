#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>

// ---------------------------------------------------------
// 底层 NTAPI 结构体和函数指针定义
// ---------------------------------------------------------
#define ProcessProtectionInformation 61

typedef struct _PS_PROTECTION {
    union {
        UCHAR Level;
        struct {
            UCHAR Type   : 3;
            UCHAR Audit  : 1;                  // Reserved
            UCHAR Signer : 4;
        };
    };
} PS_PROTECTION, *PPS_PROTECTION;

typedef NTSTATUS (WINAPI *NTQUERYINFORMATIONPROCESS)(
    HANDLE ProcessHandle,
    DWORD ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

// ---------------------------------------------------------
// 获取字符串描述的辅助函数
// ---------------------------------------------------------
const char* GetProtectionTypeStr(UCHAR type) {
    switch (type) {
        case 0: return "None";
        case 1: return "ProtectedLight (PPL)";
        case 2: return "Protected (PP)";
        default: return "Unknown";
    }
}

const char* GetSignerStr(UCHAR signer) {
    switch (signer) {
        case 0: return "None";
        case 1: return "Authenticode";
        case 2: return "CodeGen";
        case 3: return "Antimalware";
        case 4: return "Lsa";
        case 5: return "Windows";
        case 6: return "WinTcb";
        case 7: return "WinSystem";
        case 8: return "App";
        default: return "Unknown";
    }
}

// ---------------------------------------------------------
// 提权函数，获取调试特权 (SeDebugPrivilege)
// ---------------------------------------------------------
BOOL EnableDebugPrivilege() {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return FALSE;
    }

    if (!LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        CloseHandle(hToken);
        return FALSE;
    }

    CloseHandle(hToken);
    return (GetLastError() == ERROR_SUCCESS);
}

// ---------------------------------------------------------
// 主函数
// ---------------------------------------------------------
int main() {
    // 1. 尝试提权（如果以管理员身份运行，能看到更多系统进程）
    if (!EnableDebugPrivilege()) {
        printf("[!] Warning: Could not get SeDebugPrivilege. Please run as Administrator for better results.\n");
    }

    // 2. 动态加载 NtQueryInformationProcess
    HMODULE hNtDll = GetModuleHandleA("ntdll.dll");
    if (!hNtDll) {
        printf("[-] Failed to get ntdll.dll handle.\n");
        return 1;
    }

    NTQUERYINFORMATIONPROCESS NtQueryInformationProcess = 
        (NTQUERYINFORMATIONPROCESS)GetProcAddress(hNtDll, "NtQueryInformationProcess");

    if (!NtQueryInformationProcess) {
        printf("[-] Failed to find NtQueryInformationProcess.\n");
        return 1;
    }

    // 3. 创建进程快照
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        printf("[-] Failed to create process snapshot.\n");
        return 1;
    }

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    if (!Process32First(hSnapshot, &pe32)) {
        CloseHandle(hSnapshot);
        return 1;
    }

    printf("%-6s | %-30s | %-20s | %-15s | %s\n", 
           "PID", "Process Name", "Protection Type", "Signer", "Byte Level");
    printf("------------------------------------------------------------------------------------------------\n");

    typedef struct {
        DWORD pid;
        char name[MAX_PATH];
    } FailedProcess;

    int totalCount = 0;
    int successCount = 0;
    int failCount = 0;
    int protectedCount = 0;
    int maxFailed = 4096;
    
    FailedProcess* failedProcs = (FailedProcess*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, maxFailed * sizeof(FailedProcess));

    // 4. 遍历所有进程
    do {
        totalCount++;

        // PPL 进程允许使用 PROCESS_QUERY_LIMITED_INFORMATION 权限打开句柄进行查询
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe32.th32ProcessID);
        if (hProcess) {
            PS_PROTECTION protection = {0};
            ULONG returnLength = 0;

            NTSTATUS status = NtQueryInformationProcess(
                hProcess, 
                ProcessProtectionInformation, 
                &protection, 
                sizeof(protection), 
                &returnLength
            );

            // NT_SUCCESS 宏 (status >= 0)
            if (status >= 0) {
                successCount++;
                // 如果 Level 大于 0，说明具有某种保护 (PP 或 PPL)
                if (protection.Level > 0) {
                    protectedCount++;
                    printf("%-6lu | %-30s | %-20s | %-15s | 0x%02X\n",
                           pe32.th32ProcessID,
                           pe32.szExeFile,
                           GetProtectionTypeStr(protection.Type),
                           GetSignerStr(protection.Signer),
                           protection.Level);
                }
            } else {
                if (failedProcs && failCount < maxFailed) {
                    failedProcs[failCount].pid = pe32.th32ProcessID;
                    lstrcpynA(failedProcs[failCount].name, pe32.szExeFile, MAX_PATH);
                }
                failCount++;
            }

            CloseHandle(hProcess);
        } else {
            if (failedProcs && failCount < maxFailed) {
                failedProcs[failCount].pid = pe32.th32ProcessID;
                lstrcpynA(failedProcs[failCount].name, pe32.szExeFile, MAX_PATH);
            }
            failCount++;
        }
    } while (Process32Next(hSnapshot, &pe32));

    printf("------------------------------------------------------------------------------------------------\n");
    printf("\n[*] Scan Summary:\n");
    printf("    Total Processes Iterated : %d\n", totalCount);
    printf("    Successfully Queried     : %d\n", successCount);
    printf("    Failed to Open/Query     : %d\n", failCount);
    printf("    Protected (PP/PPL) Found : %d\n", protectedCount);
    printf("\n");

    if (failCount > 0 && failedProcs) {
        printf("[*] Failed Processes List:\n");
        for (int i = 0; i < failCount && i < maxFailed; i++) {
            printf("    PID: %-6lu | %s\n", failedProcs[i].pid, failedProcs[i].name);
        }
        if (failCount > maxFailed) {
            printf("    ... and %d more not displayed.\n", failCount - maxFailed);
        }
        printf("\n");
    }

    if (failedProcs) {
        HeapFree(GetProcessHeap(), 0, failedProcs);
    }

    CloseHandle(hSnapshot);
    return 0;
}
