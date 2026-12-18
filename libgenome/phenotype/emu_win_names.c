#define _GNU_SOURCE
/*
 * emu_win_names.c - the names the modelled Windows libraries export and have no behaviour for.
 *
 * WHY THEY ARE HERE. A protector does not import what it uses: it walks a library's export directory by
 * hashing every name, and patches the first bytes of each function it finds (VirtualProtect, then a jump).
 * A name this environment does not list is a lookup that ends at the end of the table with no answer, and
 * the protector carries the zero it got into the next step - measured on five Themida samples, a call to
 * VirtualProtect(0, 5, ...) and, a few thousand instructions later, a store through a pointer built from
 * data nobody wrote. With the names below, and nothing else changed, the same loaders ran on to the
 * function that hands over to the program (see the note beside KGENOME_EMU_WIN_MOD_MSCOREE).
 *
 * A name here has a stub in its library and answers 0, which is what the null-call policy answers for a
 * name the environment lacks. It is counted (kgenome_emu_unmodelled_calls), not ignored. A name with a
 * handler is in win_api[] in emu_win.c and wins when a name is in both.
 *
 * WHERE THE LISTS CAME FROM, AND WHY EACH NAME IS KNOWN TO BE REAL. Two sources, both evidence and neither a
 * guess: the names the import tables of 29,518 files (Bazaar 2026.08, the Sality set, the MalwareLab directory)
 * bind to these libraries - a binary that runs imported a name that exists - and the names the Themida
 * loaders themselves resolved from a candidate dictionary (a hash match is an existing export), plus
 * ntdll!DbgBreakPoint and DbgUiRemoteBreakin, which they patch. No file of the real libraries was read, so the
 * lists are a LOWER bound on what the libraries export, and a name outside them still gets the null answer.
 *
 * THE ARGUMENT COUNT is the i386 stdcall one (the callee pops it) and 0xff where it is not known: such a stub
 * returns with no cleanup, and a call of one is counted as guessed (kgenome_emu_unmodelled_guessed), because a guess about
 * the stack is a result that may be wrong and must say so. wsprintf, a cdecl varargs function, is modelled (emu_win.c).
 *
 * WHAT A LIST COSTS. A protector's lookup is a walk down the sorted names, so a longer list is more
 * instructions per lookup (the Themida samples spend about 5-7 percent of their run in it). That is a cost
 * of being a faithful library and is paid by the run that asked.
 */
#include "emu_win_private.h"
#include "emu_obs_private.h"
static const struct kgenome_emu_win_name names_kernel32[] = {
	{ "AcquireSRWLockExclusive", 255 }, { "AcquireSRWLockShared", 255 }, { "ActivateActCtx", 255 },
	{ "AddAtomA", 255 }, { "AddAtomW", 255 }, { "AddConsoleAliasA", 255 }, { "AddConsoleAliasW", 255 },
	{ "AddRefActCtx", 255 }, { "AddVectoredContinueHandler", 255 }, { "AllocConsole", 255 },
	{ "ApplicationRecoveryFinished", 255 }, { "ApplicationRecoveryInProgress", 255 },
	{ "AreFileApisANSI", 255 }, { "AssignProcessToJobObject", 2 }, { "AttachConsole", 255 },
	{ "BackupRead", 255 }, { "BackupSeek", 255 }, { "BackupWrite", 255 }, { "Beep", 255 },
	{ "BeginUpdateResourceA", 255 }, { "BeginUpdateResourceW", 255 }, { "BuildCommDCBA", 255 },
	{ "BuildCommDCBAndTimeoutsA", 255 }, { "BuildCommDCBAndTimeoutsW", 255 }, { "BuildCommDCBW", 255 },
	{ "CallNamedPipeA", 255 }, { "CancelIo", 1 }, { "CancelIoEx", 255 }, { "CancelSynchronousIo", 255 },
	{ "CancelThreadpoolIo", 255 }, { "CancelTimerQueueTimer", 255 }, { "ChangeTimerQueueTimer", 255 },
	{ "CheckNameLegalDOS8Dot3A", 255 }, { "CheckRemoteDebuggerPresent", 2 }, { "ClearCommBreak", 255 },
	{ "ClearCommError", 255 }, { "ClosePseudoConsole", 255 }, { "CloseThreadpoolIo", 255 },
	{ "CloseThreadpoolTimer", 255 }, { "CloseThreadpoolWait", 255 }, { "CloseThreadpoolWork", 255 },
	{ "CommConfigDialogA", 255 }, { "CommConfigDialogW", 255 }, { "CompareFileTime", 2 },
	{ "CompareStringA", 255 }, { "CompareStringEx", 255 }, { "CompareStringOrdinal", 255 },
	{ "CompareStringW", 255 }, { "ConnectNamedPipe", 2 }, { "ContinueDebugEvent", 255 },
	{ "ConvertDefaultLocale", 255 }, { "ConvertFiberToThread", 255 }, { "ConvertThreadToFiber", 255 },
	{ "ConvertThreadToFiberEx", 255 }, { "CopyContext", 255 }, { "CopyFile2", 3 }, { "CopyFileA", 3 },
	{ "CopyFileExA", 6 }, { "CopyFileExW", 6 }, { "CopyFileW", 3 }, { "CreateActCtxA", 255 },
	{ "CreateActCtxW", 255 }, { "CreateConsoleScreenBuffer", 255 }, { "CreateDirectoryA", 2 },
	{ "CreateDirectoryExA", 255 }, { "CreateDirectoryExW", 255 }, { "CreateDirectoryW", 2 },
	{ "CreateEventA", 4 }, { "CreateEventExW", 255 }, { "CreateEventW", 4 }, { "CreateFiber", 255 },
	{ "CreateFiberEx", 255 }, { "CreateFile2", 255 }, { "CreateFileMappingA", 6 }, { "CreateFileMappingW", 6 },
	{ "CreateFileW", 7 }, { "CreateHardLinkW", 255 }, { "CreateIoCompletionPort", 4 },
	{ "CreateJobObjectA", 2 }, { "CreateJobObjectW", 255 }, { "CreateMailslotA", 255 },
	{ "CreateMailslotW", 255 }, { "CreateMemoryResourceNotification", 255 }, { "CreateMutexA", 3 },
	{ "CreateMutexExW", 255 }, { "CreateMutexW", 3 }, { "CreateNamedPipeA", 8 }, { "CreateNamedPipeW", 8 },
	{ "CreatePipe", 4 }, { "CreateProcessA", 10 }, { "CreateProcessW", 10 }, { "CreatePseudoConsole", 255 },
	{ "CreateRemoteThread", 7 }, { "CreateSemaphoreA", 4 }, { "CreateSemaphoreExW", 255 },
	{ "CreateSemaphoreW", 4 }, { "CreateSymbolicLinkW", 255 }, { "CreateThreadpoolCleanupGroup", 255 },
	{ "CreateThreadpoolIo", 255 }, { "CreateThreadpoolTimer", 255 }, { "CreateThreadpoolWait", 255 },
	{ "CreateThreadpoolWork", 255 }, { "CreateTimerQueue", 255 }, { "CreateTimerQueueTimer", 255 },
	{ "CreateToolhelp32Snapshot", 2 }, { "CreateWaitableTimerA", 255 }, { "CreateWaitableTimerExW", 4 },
	{ "CreateWaitableTimerW", 3 }, { "DeactivateActCtx", 255 }, { "DebugActiveProcess", 1 },
	{ "DebugActiveProcessStop", 255 }, { "DebugBreak", 0 }, { "DefineDosDeviceA", 255 },
	{ "DefineDosDeviceW", 255 }, { "DelayLoadFailureHook", 255 }, { "DeleteAtom", 255 }, { "DeleteFiber", 255 },
	{ "DeleteFileW", 1 }, { "DeleteProcThreadAttributeList", 255 }, { "DeleteTimerQueue", 255 },
	{ "DeleteTimerQueueEx", 255 }, { "DeleteTimerQueueTimer", 255 }, { "DeleteVolumeMountPointA", 255 },
	{ "DeleteVolumeMountPointW", 255 }, { "DeviceIoControl", 8 }, { "DisconnectNamedPipe", 1 },
	{ "DnsHostnameToComputerNameW", 255 }, { "DosDateTimeToFileTime", 255 }, { "DuplicateHandle", 7 },
	{ "EndUpdateResourceA", 255 }, { "EndUpdateResourceW", 255 }, { "EnumCalendarInfoA", 255 },
	{ "EnumCalendarInfoExA", 255 }, { "EnumCalendarInfoExW", 255 }, { "EnumCalendarInfoW", 255 },
	{ "EnumDateFormatsA", 255 }, { "EnumDateFormatsExA", 255 }, { "EnumDateFormatsW", 255 },
	{ "EnumResourceLanguagesA", 255 }, { "EnumResourceLanguagesW", 255 }, { "EnumResourceNamesA", 255 },
	{ "EnumResourceNamesW", 255 }, { "EnumResourceTypesA", 255 }, { "EnumResourceTypesW", 255 },
	{ "EnumSystemCodePagesA", 255 }, { "EnumSystemCodePagesW", 255 }, { "EnumSystemFirmwareTables", 3 },
	{ "EnumSystemGeoID", 255 }, { "EnumSystemLocalesA", 255 }, { "EnumSystemLocalesEx", 255 },
	{ "EnumSystemLocalesW", 255 }, { "EnumTimeFormatsA", 255 }, { "EnumTimeFormatsW", 255 },
	{ "EnumUILanguagesA", 255 }, { "EnumUILanguagesW", 255 }, { "EraseTape", 255 },
	{ "EscapeCommFunction", 255 }, { "ExitThread", 1 }, { "ExpandEnvironmentStringsA", 3 },
	{ "ExpandEnvironmentStringsW", 3 }, { "FatalAppExitA", 255 }, { "FatalExit", 255 },
	{ "FileTimeToDosDateTime", 255 }, { "FileTimeToLocalFileTime", 2 }, { "FileTimeToSystemTime", 2 },
	{ "FillConsoleOutputAttribute", 255 }, { "FillConsoleOutputCharacterA", 255 },
	{ "FillConsoleOutputCharacterW", 255 }, { "FindActCtxSectionStringA", 255 },
	{ "FindActCtxSectionStringW", 255 }, { "FindAtomA", 255 }, { "FindAtomW", 255 },
	{ "FindCloseChangeNotification", 255 }, { "FindFirstChangeNotificationA", 255 },
	{ "FindFirstChangeNotificationW", 255 }, { "FindFirstFileA", 2 }, { "FindFirstFileExA", 255 },
	{ "FindFirstFileExW", 255 }, { "FindFirstFileW", 2 }, { "FindFirstStreamW", 255 },
	{ "FindFirstVolumeA", 255 }, { "FindFirstVolumeMountPointA", 255 }, { "FindFirstVolumeMountPointW", 255 },
	{ "FindFirstVolumeW", 255 }, { "FindNLSStringEx", 255 }, { "FindNextChangeNotification", 255 },
	{ "FindNextFileA", 2 }, { "FindNextFileW", 2 }, { "FindNextStreamW", 255 }, { "FindNextVolumeA", 255 },
	{ "FindNextVolumeMountPointA", 255 }, { "FindNextVolumeMountPointW", 255 }, { "FindNextVolumeW", 255 },
/* KNOWN DEFECT EMU-RES-STUBS (2026-12-18, Inference) [sev L]: the resource APIs (FindResource*, LoadIcon*, LoadBitmap*) answer 0.
 * Trigger: a GUI PE that reads a string resource. Effect: a wide-string scan over NULL (rip M, cause Inference). Reproducer:
 * /mnt/games/normtest/audit_emucrash/work/samples/ml/15c63318*.pe32 with the EMU-STARTUPINFO fix. Fix: model FindResource/LoadResource/LockResource/SizeofResource
 * over the image's resource directory. */
	{ "FindResourceA", 255 }, { "FindResourceExA", 255 }, { "FindResourceExW", 255 }, { "FindResourceW", 255 },
	{ "FindStringOrdinal", 255 }, { "FindVolumeClose", 255 }, { "FindVolumeMountPointClose", 255 },
	{ "FlsAlloc", 1 }, { "FlsFree", 1 }, { "FlsGetValue", 1 }, { "FlsSetValue", 2 },
	{ "FlushConsoleInputBuffer", 255 }, { "FlushProcessWriteBuffers", 255 }, { "FlushViewOfFile", 255 },
	{ "FoldStringA", 255 }, { "FoldStringW", 255 }, { "FormatMessageA", 7 }, { "FormatMessageW", 7 },
	{ "FreeConsole", 255 }, { "FreeLibraryAndExitThread", 255 }, { "FreeLibraryWhenCallbackReturns", 255 },
	{ "FreeResource", 255 }, { "FreeUserPhysicalPages", 255 }, { "GenerateConsoleCtrlEvent", 255 },
	{ "GetActiveProcessorCount", 255 }, { "GetActiveProcessorGroupCount", 255 }, { "GetAtomNameA", 255 },
	{ "GetAtomNameW", 255 }, { "GetBinaryTypeA", 255 }, { "GetBinaryTypeW", 255 }, { "GetCPInfoExA", 255 },
	{ "GetCPInfoExW", 255 }, { "GetCalendarInfoA", 255 }, { "GetCalendarInfoW", 255 }, { "GetCommMask", 255 },
	{ "GetCommModemStatus", 255 }, { "GetCommProperties", 255 }, { "GetCommState", 255 },
	{ "GetCommTimeouts", 255 }, { "GetCompressedFileSizeA", 255 }, { "GetCompressedFileSizeW", 255 },
	{ "GetComputerNameA", 2 }, { "GetComputerNameExA", 255 }, { "GetComputerNameExW", 255 },
	{ "GetComputerNameW", 2 }, { "GetConsoleAliasA", 255 }, { "GetConsoleAliasExesLengthA", 255 },
	{ "GetConsoleAliasExesLengthW", 255 }, { "GetConsoleAliasExesW", 255 }, { "GetConsoleAliasW", 255 },
	{ "GetConsoleAliasesA", 255 }, { "GetConsoleAliasesLengthA", 255 }, { "GetConsoleAliasesLengthW", 255 },
	{ "GetConsoleAliasesW", 255 }, { "GetConsoleCP", 255 }, { "GetConsoleCursorInfo", 255 },
	{ "GetConsoleDisplayMode", 255 }, { "GetConsoleFontSize", 255 }, { "GetConsoleMode", 2 },
	{ "GetConsoleOutputCP", 255 }, { "GetConsoleProcessList", 255 }, { "GetConsoleScreenBufferInfo", 255 },
	{ "GetConsoleSelectionInfo", 255 }, { "GetConsoleTitleA", 255 }, { "GetConsoleTitleW", 255 },
	{ "GetConsoleWindow", 255 }, { "GetCurrencyFormatA", 255 }, { "GetCurrencyFormatEx", 255 },
	{ "GetCurrencyFormatW", 255 }, { "GetCurrentActCtx", 255 }, { "GetCurrentConsoleFont", 255 },
	{ "GetCurrentDirectoryA", 2 }, { "GetCurrentDirectoryW", 2 }, { "GetCurrentProcessorNumber", 255 },
	{ "GetCurrentProcessorNumberEx", 255 }, { "GetDateFormatA", 255 }, { "GetDateFormatEx", 255 },
	{ "GetDateFormatW", 255 }, { "GetDefaultCommConfigA", 255 }, { "GetDefaultCommConfigW", 255 },
	{ "GetDevicePowerState", 255 }, { "GetDiskFreeSpaceA", 255 }, { "GetDiskFreeSpaceExA", 4 },
	{ "GetDiskFreeSpaceExW", 4 }, { "GetDiskFreeSpaceW", 255 }, { "GetDllDirectoryA", 255 },
	{ "GetDriveTypeA", 1 }, { "GetDriveTypeW", 1 }, { "GetDynamicTimeZoneInformation", 255 },
	{ "GetEnabledXStateFeatures", 255 }, { "GetEnvironmentStrings", 255 },
	{ "GetEnvironmentVariableA", 3 }, { "GetEnvironmentVariableW", 3 },
	{ "GetErrorMode", 255 }, { "GetExitCodeProcess", 2 }, { "GetExitCodeThread", 2 },
	{ "GetFileAttributesExA", 3 }, { "GetFileAttributesExW", 3 }, { "GetFileAttributesW", 1 },
	{ "GetFileInformationByHandle", 2 }, { "GetFileInformationByHandleEx", 255 }, { "GetFileSizeEx", 2 },
	{ "GetFileTime", 4 }, { "GetFileType", 1 }, { "GetFinalPathNameByHandleW", 255 },
	{ "GetFirmwareEnvironmentVariableA", 255 }, { "GetFirmwareEnvironmentVariableW", 255 },
	{ "GetFullPathNameA", 4 }, { "GetFullPathNameW", 4 }, { "GetGeoInfoA", 255 }, { "GetGeoInfoW", 255 },
	{ "GetHandleInformation", 255 }, { "GetLargePageMinimum", 255 }, { "GetLargestConsoleWindowSize", 255 },
	{ "GetLocalTime", 1 }, { "GetLocaleInfoA", 4 }, { "GetLocaleInfoEx", 255 }, { "GetLocaleInfoW", 4 },
	{ "GetLogicalDriveStringsA", 2 }, { "GetLogicalDriveStringsW", 2 }, { "GetLogicalDrives", 0 },
	{ "GetLogicalProcessorInformation", 255 }, { "GetLogicalProcessorInformationEx", 255 },
	{ "GetLongPathNameA", 255 }, { "GetLongPathNameW", 255 }, { "GetMailslotInfo", 255 },
	{ "GetMaximumProcessorCount", 255 }, { "GetModuleHandleExA", 3 }, { "GetModuleHandleExW", 3 },
	{ "GetNamedPipeHandleStateA", 255 }, { "GetNamedPipeHandleStateW", 255 }, { "GetNativeSystemInfo", 1 },
	{ "GetNumaAvailableMemoryNode", 255 }, { "GetNumaHighestNodeNumber", 255 },
	{ "GetNumaNodeProcessorMask", 255 }, { "GetNumaProcessorNode", 255 }, { "GetNumaProcessorNodeEx", 255 },
	{ "GetNumberFormatA", 255 }, { "GetNumberFormatEx", 255 }, { "GetNumberFormatW", 255 },
	{ "GetNumberOfConsoleInputEvents", 255 }, { "GetNumberOfConsoleMouseButtons", 255 },
	{ "GetOverlappedResult", 4 }, { "GetPhysicallyInstalledSystemMemory", 255 }, { "GetPriorityClass", 1 },
	{ "GetPrivateProfileIntA", 4 }, { "GetPrivateProfileIntW", 4 }, { "GetPrivateProfileSectionA", 255 },
	{ "GetPrivateProfileSectionNamesA", 255 }, { "GetPrivateProfileSectionNamesW", 255 },
	{ "GetPrivateProfileSectionW", 4 }, { "GetPrivateProfileStringA", 6 }, { "GetPrivateProfileStringW", 6 },
	{ "GetPrivateProfileStructA", 255 }, { "GetPrivateProfileStructW", 255 }, { "GetProcessAffinityMask", 3 },
	{ "GetProcessGroupAffinity", 255 }, { "GetProcessHandleCount", 255 }, { "GetProcessHeaps", 255 },
	{ "GetProcessId", 1 }, { "GetProcessIoCounters", 255 }, { "GetProcessMitigationPolicy", 255 },
	{ "GetProcessPriorityBoost", 255 }, { "GetProcessShutdownParameters", 255 }, { "GetProcessTimes", 5 },
	{ "GetProcessVersion", 255 }, { "GetProcessWorkingSetSize", 255 }, { "GetProductInfo", 255 },
	{ "GetProfileIntA", 255 }, { "GetProfileIntW", 255 }, { "GetProfileSectionA", 255 },
	{ "GetProfileSectionW", 255 }, { "GetProfileStringA", 255 }, { "GetProfileStringW", 255 },
	{ "GetQueuedCompletionStatus", 5 }, { "GetQueuedCompletionStatusEx", 6 }, { "GetShortPathNameA", 255 },
	{ "GetShortPathNameW", 255 }, { "GetStringTypeA", 255 }, { "GetStringTypeExA", 255 },
	{ "GetStringTypeExW", 255 }, { "GetStringTypeW", 255 }, { "GetSystemDefaultLCID", 0 },
	{ "GetSystemDefaultLangID", 0 }, { "GetSystemDefaultLocaleName", 255 },
	{ "GetSystemDefaultUILanguage", 255 }, { "GetSystemDirectoryW", 2 }, { "GetSystemFirmwareTable", 4 },
	{ "GetSystemPowerStatus", 255 }, { "GetSystemTime", 1 }, { "GetSystemTimeAdjustment", 255 },
	{ "GetSystemTimePreciseAsFileTime", 1 }, { "GetSystemTimes", 255 }, { "GetSystemWindowsDirectoryA", 255 },
	{ "GetSystemWindowsDirectoryW", 255 }, { "GetSystemWow64DirectoryW", 255 }, { "GetTapeParameters", 255 },
	{ "GetTapePosition", 255 }, { "GetTapeStatus", 255 }, { "GetTempFileNameA", 4 }, { "GetTempFileNameW", 4 },
	{ "GetTempPathW", 2 }, { "GetThreadContext", 2 }, { "GetThreadErrorMode", 255 },
	{ "GetThreadGroupAffinity", 255 }, { "GetThreadIOPendingFlag", 255 }, { "GetThreadId", 1 },
	{ "GetThreadIdealProcessorEx", 255 }, { "GetThreadLocale", 255 }, { "GetThreadPreferredUILanguages", 255 },
	{ "GetThreadPriority", 1 }, { "GetThreadPriorityBoost", 255 }, { "GetThreadTimes", 5 },
	{ "GetThreadUILanguage", 255 }, { "GetTickCount64", 0 }, { "GetTimeFormatA", 255 },
	{ "GetTimeFormatEx", 255 }, { "GetTimeFormatW", 255 }, { "GetTimeZoneInformation", 1 },
	{ "GetTimeZoneInformationForYear", 255 }, { "GetUserDefaultGeoName", 255 }, { "GetUserDefaultLCID", 0 },
	{ "GetUserDefaultLangID", 0 }, { "GetUserDefaultLocaleName", 255 }, { "GetUserDefaultUILanguage", 0 },
	{ "GetUserGeoID", 255 }, { "GetUserPreferredUILanguages", 255 }, { "GetVersionExA", 255 },
	{ "GetVersionExW", 255 }, { "GetVolumeInformationA", 8 }, { "GetVolumeInformationW", 8 },
	{ "GetVolumeNameForVolumeMountPointA", 255 }, { "GetVolumeNameForVolumeMountPointW", 255 },
	{ "GetVolumePathNameA", 255 }, { "GetVolumePathNameW", 255 }, { "GetVolumePathNamesForVolumeNameA", 255 },
	{ "GetVolumePathNamesForVolumeNameW", 255 }, { "GetWindowsDirectoryW", 2 }, { "GetWriteWatch", 255 },
	{ "GlobalAddAtomA", 255 }, { "GlobalAddAtomW", 255 }, { "GlobalDeleteAtom", 255 },
	{ "GlobalFindAtomA", 255 }, { "GlobalFindAtomW", 255 }, { "GlobalFlags", 255 },
	{ "GlobalGetAtomNameA", 255 }, { "GlobalGetAtomNameW", 255 }, { "GlobalHandle", 255 },
/* KNOWN DEFECT EMU-GLOBALLOCK (2026-12-18, M) [sev M]: GlobalLock is export-only and answers 0 (a NULL pointer).
 * Trigger: MFC start-up (29 bz pe32). Effect: MFC writes through NULL or throws CMemoryException; the throw then needs RtlUnwind,
 * also export-only (EMU-WINEXC). Reproducer: /mnt/games/normtest/audit_emucrash/work/samples/bz/02a97b438854101f.pe32 with the EMU-STARTUPINFO fix.
 * Fix: model GlobalAlloc/GlobalLock/GlobalUnlock/GlobalFree over the heap (a handle is the pointer), then RtlUnwind. */
	{ "GlobalLock", 255 }, { "GlobalMemoryStatus", 1 }, { "GlobalMemoryStatusEx", 1 }, { "GlobalReAlloc", 255 },
	{ "GlobalSize", 255 }, { "GlobalUnWire", 255 }, { "GlobalUnfix", 255 }, { "GlobalUnlock", 255 },
	{ "GlobalWire", 255 }, { "HeapCompact", 255 }, { "HeapLock", 255 }, { "HeapQueryInformation", 255 },
	{ "HeapSetInformation", 255 }, { "HeapUnlock", 255 }, { "HeapValidate", 255 }, { "HeapWalk", 255 },
	{ "InitAtomTable", 255 }, { "InitOnceBeginInitialize", 255 }, { "InitOnceComplete", 255 },
	{ "InitOnceExecuteOnce", 255 }, { "InitializeConditionVariable", 255 }, { "InitializeContext", 255 },
	{ "InitializeCriticalSectionEx", 3 }, { "InitializeProcThreadAttributeList", 255 },
	{ "InitializeSListHead", 255 }, { "InitializeSRWLock", 255 }, { "InterlockedExchangeAdd", 255 },
	{ "InterlockedFlushSList", 255 }, { "InterlockedPopEntrySList", 255 }, { "InterlockedPushEntrySList", 255 },
	{ "IsBadCodePtr", 255 }, { "IsBadStringPtrA", 255 }, { "IsBadStringPtrW", 255 }, { "IsDBCSLeadByte", 255 },
	{ "IsDBCSLeadByteEx", 255 }, { "IsProcessInJob", 255 }, { "IsSystemResumeAutomatic", 255 },
	{ "IsThreadAFiber", 255 }, { "IsValidLanguageGroup", 255 }, { "IsValidLocale", 255 },
	{ "IsValidLocaleName", 255 }, { "IsWow64Process", 2 }, { "IsWow64Process2", 3 },
	{ "K32EmptyWorkingSet", 255 }, { "K32EnumDeviceDrivers", 255 }, { "K32EnumProcessModules", 255 },
	{ "K32EnumProcessModulesEx", 255 }, { "K32EnumProcesses", 255 }, { "K32GetDeviceDriverBaseNameA", 255 },
	{ "K32GetModuleBaseNameA", 255 }, { "K32GetModuleBaseNameW", 255 }, { "K32GetModuleFileNameExA", 255 },
	{ "K32GetModuleFileNameExW", 255 }, { "K32GetModuleInformation", 255 }, { "K32GetPerformanceInfo", 255 },
	{ "K32GetProcessImageFileNameW", 255 }, { "K32GetProcessMemoryInfo", 255 }, { "LCIDToLocaleName", 255 },
	{ "LCMapStringA", 255 }, { "LCMapStringEx", 255 }, { "LCMapStringW", 255 }, { "LoadLibraryExA", 3 },
	{ "LoadLibraryExW", 3 }, { "LoadResource", 255 }, { "LocalCompact", 255 }, { "LocalFileTimeToFileTime", 2 },
	{ "LocalFlags", 255 }, { "LocalLock", 255 }, { "LocalReAlloc", 255 }, { "LocalShrink", 255 },
	{ "LocalSize", 255 }, { "LocalUnlock", 255 }, { "LocaleNameToLCID", 255 }, { "LocateXStateFeature", 255 },
	{ "LockFile", 5 }, { "LockFileEx", 6 }, { "LockResource", 255 }, { "MapViewOfFile", 5 },
	{ "MapViewOfFileEx", 6 }, { "Module32First", 2 }, { "Module32FirstW", 255 }, { "Module32Next", 2 },
	{ "Module32NextW", 255 }, { "MoveFileA", 2 }, { "MoveFileExA", 3 }, { "MoveFileExW", 3 },
	{ "MoveFileW", 2 }, { "MoveFileWithProgressA", 255 }, { "MoveFileWithProgressW", 255 }, { "MulDiv", 255 },
	{ "OpenEventA", 3 }, { "OpenEventW", 3 }, { "OpenFile", 3 }, { "OpenFileMappingA", 3 },
	{ "OpenFileMappingW", 3 }, { "OpenJobObjectA", 255 }, { "OpenMutexA", 3 }, { "OpenMutexW", 3 },
	{ "OpenProcess", 3 }, { "OpenSemaphoreA", 255 }, { "OpenSemaphoreW", 255 }, { "OpenThread", 3 },
	{ "OpenWaitableTimerA", 255 }, { "OpenWaitableTimerW", 255 }, { "OutputDebugStringW", 1 },
	{ "PeekConsoleInputA", 255 }, { "PeekConsoleInputW", 255 }, { "PeekNamedPipe", 6 },
	{ "PostQueuedCompletionStatus", 4 }, { "PowerClearRequest", 255 }, { "PrepareTape", 255 },
	{ "Process32First", 2 }, { "Process32FirstW", 2 }, { "Process32Next", 2 }, { "Process32NextW", 2 },
	{ "ProcessIdToSessionId", 255 }, { "PulseEvent", 1 }, { "PurgeComm", 255 }, { "QueryActCtxW", 255 },
	{ "QueryDepthSList", 255 }, { "QueryDosDeviceA", 255 }, { "QueryDosDeviceW", 255 },
	{ "QueryFullProcessImageNameA", 255 }, { "QueryFullProcessImageNameW", 255 },
	{ "QueryInformationJobObject", 255 }, { "QueryMemoryResourceNotification", 255 },
	{ "QueryProcessCycleTime", 255 }, { "QueryThreadCycleTime", 255 }, { "QueryUnbiasedInterruptTime", 255 },
	{ "QueueUserAPC", 255 }, { "QueueUserWorkItem", 255 }, { "RaiseFailFastException", 255 },
	{ "ReOpenFile", 255 }, { "ReadConsoleA", 255 }, { "ReadConsoleInputA", 255 }, { "ReadConsoleInputW", 255 },
	{ "ReadConsoleOutputA", 255 }, { "ReadConsoleOutputAttribute", 255 },
	{ "ReadConsoleOutputCharacterA", 255 }, { "ReadConsoleOutputCharacterW", 255 },
	{ "ReadConsoleOutputW", 255 }, { "ReadConsoleW", 255 }, { "ReadDirectoryChangesW", 255 },
	{ "ReadFileEx", 5 }, { "ReadFileScatter", 255 }, { "ReadProcessMemory", 5 },
	{ "RegisterApplicationRecoveryCallback", 255 }, { "RegisterApplicationRestart", 255 },
	{ "RegisterWaitForSingleObject", 255 }, { "ReleaseActCtx", 255 }, { "ReleaseMutex", 1 },
	{ "ReleaseSRWLockExclusive", 255 }, { "ReleaseSRWLockShared", 255 }, { "ReleaseSemaphore", 3 },
	{ "RemoveDirectoryA", 1 }, { "RemoveDirectoryW", 1 }, { "ReplaceFileA", 255 }, { "ReplaceFileW", 255 },
	{ "RequestWakeupLatency", 255 }, { "ResetEvent", 1 }, { "ResetWriteWatch", 255 },
	{ "ResizePseudoConsole", 255 }, { "ResolveDelayLoadedAPI", 255 }, { "ResolveLocaleName", 255 },
	{ "RtlAddFunctionTable", 3 }, { "RtlCaptureContext", 1 }, { "RtlCaptureStackBackTrace", 255 },
	{ "RtlDeleteFunctionTable", 1 }, { "RtlInstallFunctionTableCallback", 255 },
	{ "RtlLookupFunctionEntry", 3 }, { "RtlMoveMemory", 255 }, { "RtlPcToFileHeader", 255 },
	{ "RtlRestoreContext", 2 }, { "RtlUnwind", 4 }, { "RtlUnwindEx", 255 }, { "RtlVirtualUnwind", 8 },
	{ "ScrollConsoleScreenBufferA", 255 }, { "ScrollConsoleScreenBufferW", 255 }, { "SearchPathA", 6 },
	{ "SearchPathW", 6 }, { "SetCalendarInfoA", 255 }, { "SetCalendarInfoW", 255 }, { "SetCommBreak", 255 },
	{ "SetCommMask", 255 }, { "SetCommState", 255 }, { "SetCommTimeouts", 255 }, { "SetComputerNameA", 255 },
	{ "SetComputerNameExW", 255 }, { "SetComputerNameW", 255 }, { "SetConsoleActiveScreenBuffer", 255 },
	{ "SetConsoleCP", 255 }, { "SetConsoleCursorInfo", 255 }, { "SetConsoleCursorPosition", 255 },
	{ "SetConsoleDisplayMode", 255 }, { "SetConsoleMode", 255 }, { "SetConsoleOutputCP", 255 },
	{ "SetConsoleScreenBufferSize", 255 }, { "SetConsoleTextAttribute", 255 }, { "SetConsoleTitleA", 255 },
	{ "SetConsoleTitleW", 255 }, { "SetConsoleWindowInfo", 255 }, { "SetCriticalSectionSpinCount", 255 },
	{ "SetCurrentDirectoryA", 1 }, { "SetCurrentDirectoryW", 1 }, { "SetDefaultCommConfigA", 255 },
	{ "SetDefaultCommConfigW", 255 }, { "SetDefaultDllDirectories", 255 }, { "SetDllDirectoryA", 255 },
	{ "SetDllDirectoryW", 255 }, { "SetEndOfFile", 1 }, { "SetEvent", 1 }, { "SetFileApisToANSI", 255 },
	{ "SetFileApisToOEM", 255 }, { "SetFileAttributesA", 2 }, { "SetFileAttributesW", 2 },
	{ "SetFileCompletionNotificationModes", 255 }, { "SetFileInformationByHandle", 255 },
	{ "SetFilePointerEx", 4 }, { "SetFileShortNameA", 255 }, { "SetFileShortNameW", 255 }, { "SetFileTime", 4 },
	{ "SetFileValidData", 255 }, { "SetFirmwareEnvironmentVariableA", 255 },
	{ "SetFirmwareEnvironmentVariableW", 255 }, { "SetHandleInformation", 255 },
	{ "SetInformationJobObject", 255 }, { "SetLocalTime", 255 }, { "SetLocaleInfoA", 255 },
	{ "SetLocaleInfoW", 255 }, { "SetMailslotInfo", 255 }, { "SetNamedPipeHandleState", 255 },
	{ "SetPriorityClass", 2 }, { "SetProcessAffinityMask", 2 }, { "SetProcessInformation", 255 },
	{ "SetProcessPriorityBoost", 2 }, { "SetProcessShutdownParameters", 255 },
	{ "SetProcessWorkingSetSize", 255 }, { "SetStdHandleEx", 255 }, { "SetSystemPowerState", 255 },
	{ "SetSystemTime", 255 }, { "SetSystemTimeAdjustment", 255 }, { "SetTapeParameters", 255 },
	{ "SetThreadAffinityMask", 2 }, { "SetThreadContext", 2 }, { "SetThreadDescription", 255 },
	{ "SetThreadErrorMode", 255 }, { "SetThreadExecutionState", 255 }, { "SetThreadGroupAffinity", 255 },
	{ "SetThreadIdealProcessorEx", 255 }, { "SetThreadInformation", 255 }, { "SetThreadLocale", 255 },
	{ "SetThreadPreferredUILanguages", 255 }, { "SetThreadPriority", 2 }, { "SetThreadPriorityBoost", 255 },
	{ "SetThreadStackGuarantee", 255 }, { "SetThreadUILanguage", 255 }, { "SetThreadpoolThreadMaximum", 255 },
	{ "SetThreadpoolTimer", 255 }, { "SetThreadpoolWait", 255 }, { "SetTimeZoneInformation", 255 },
	{ "SetTimerQueueTimer", 255 }, { "SetUserGeoID", 255 }, { "SetVolumeLabelA", 255 },
	{ "SetVolumeLabelW", 255 }, { "SetVolumeMountPointA", 255 }, { "SetVolumeMountPointW", 255 },
	{ "SetWaitableTimer", 6 }, { "SetWaitableTimerEx", 255 }, { "SetXStateFeaturesMask", 255 },
	{ "SignalObjectAndWait", 4 }, { "SizeofResource", 255 }, { "SleepConditionVariableCS", 255 },
	{ "SleepConditionVariableSRW", 255 }, { "SleepEx", 2 }, { "StartThreadpoolIo", 255 },
	{ "SubmitThreadpoolWork", 255 }, { "SuspendThread", 1 }, { "SwitchToFiber", 255 }, { "SwitchToThread", 0 },
	{ "SystemTimeToFileTime", 2 }, { "SystemTimeToTzSpecificLocalTime", 255 }, { "TerminateJobObject", 2 },
	{ "TerminateThread", 2 }, { "Thread32First", 2 }, { "Thread32Next", 2 }, { "TransactNamedPipe", 255 },
	{ "TryAcquireSRWLockExclusive", 255 }, { "TryAcquireSRWLockShared", 255 }, { "TryEnterCriticalSection", 1 },
	{ "TzSpecificLocalTimeToSystemTime", 255 }, { "UnlockFile", 5 }, { "UnlockFileEx", 255 },
	{ "UnmapViewOfFile", 1 }, { "UnregisterApplicationRecoveryCallback", 255 },
	{ "UnregisterApplicationRestart", 255 }, { "UnregisterWait", 255 }, { "UnregisterWaitEx", 255 },
	{ "UpdateProcThreadAttribute", 255 }, { "UpdateResourceA", 255 }, { "UpdateResourceW", 255 },
	{ "VerLanguageNameA", 255 }, { "VerLanguageNameW", 255 }, { "VerSetConditionMask", 255 },
	{ "VerifyVersionInfoA", 255 }, { "VerifyVersionInfoW", 255 }, { "VirtualAllocEx", 5 },
	{ "VirtualAllocExNuma", 255 }, { "VirtualFreeEx", 4 }, { "VirtualLock", 255 }, { "VirtualProtectEx", 5 },
	{ "VirtualQueryEx", 4 }, { "VirtualUnlock", 255 }, { "WTSGetActiveConsoleSessionId", 255 },
	{ "WaitCommEvent", 255 }, { "WaitForDebugEvent", 255 }, { "WaitForMultipleObjects", 4 },
	{ "WaitForMultipleObjectsEx", 5 }, { "WaitForSingleObjectEx", 3 },
	{ "WaitForThreadpoolTimerCallbacks", 255 }, { "WaitForThreadpoolWaitCallbacks", 255 },
	{ "WaitForThreadpoolWorkCallbacks", 255 }, { "WaitNamedPipeA", 255 }, { "WaitNamedPipeW", 255 },
	{ "WakeAllConditionVariable", 255 }, { "WakeConditionVariable", 255 }, { "WerGetFlags", 255 },
	{ "WerRegisterRuntimeExceptionModule", 255 }, { "WerSetFlags", 255 }, { "WinExec", 255 },
	{ "Wow64DisableWow64FsRedirection", 255 }, { "Wow64GetThreadContext", 255 },
	{ "Wow64RevertWow64FsRedirection", 255 }, { "Wow64SetThreadContext", 255 }, { "WriteConsoleA", 5 },
	{ "WriteConsoleInputA", 255 }, { "WriteConsoleInputW", 255 }, { "WriteConsoleOutputA", 255 },
	{ "WriteConsoleOutputAttribute", 255 }, { "WriteConsoleOutputCharacterA", 255 },
	{ "WriteConsoleOutputCharacterW", 255 }, { "WriteConsoleOutputW", 255 }, { "WriteConsoleW", 5 },
	{ "WriteFileEx", 5 }, { "WriteFileGather", 255 }, { "WritePrivateProfileSectionA", 255 },
	{ "WritePrivateProfileSectionW", 255 }, { "WritePrivateProfileStringA", 255 },
	{ "WritePrivateProfileStringW", 255 }, { "WritePrivateProfileStructA", 255 }, { "WriteProcessMemory", 5 },
	{ "WriteProfileSectionA", 255 }, { "WriteProfileSectionW", 255 }, { "WriteProfileStringA", 255 },
	{ "WriteProfileStringW", 255 }, { "ZombifyActCtx", 255 }, { "__C_specific_handler", 255 }, { "_hread", 3 },
	{ "_hwrite", 3 }, { "_lclose", 1 }, { "_lcreat", 2 }, { "_llseek", 3 }, { "_lopen", 2 }, { "_lread", 3 },
	{ "_lwrite", 3 }, { "lstrcatW", 255 }, { "lstrcmpW", 255 }, { "lstrcmpiW", 255 }, { "lstrcpyW", 255 },
	{ "lstrcpynA", 3 }, { "lstrcpynW", 3 },
};

static const struct kgenome_emu_win_name names_ntdll[] = {
	{ "AlpcGetMessageAttribute", 255 }, { "DbgBreakPoint", 0 }, { "DbgUiRemoteBreakin", 1 },
	{ "DbgUiSetThreadDebugObject", 255 }, { "EtwEventEnabled", 255 }, { "EtwEventRegister", 255 },
	{ "EtwEventSetInformation", 255 }, { "EtwEventUnregister", 255 }, { "EtwEventWrite", 255 },
	{ "EtwEventWriteNoRegistration", 255 }, { "EtwEventWriteTransfer", 255 }, { "EtwGetTraceEnableFlags", 255 },
	{ "EtwGetTraceEnableLevel", 255 }, { "EtwGetTraceLoggerHandle", 255 }, { "EtwRegisterTraceGuidsW", 255 },
	{ "EtwTraceMessage", 255 }, { "EtwUnregisterTraceGuids", 255 }, { "LdrAccessResource", 255 },
	{ "LdrEnumerateLoadedModules", 255 }, { "LdrFindResource_U", 255 }, { "LdrGetDllHandle", 4 },
	{ "LdrLoadAlternateResourceModule", 255 }, { "LdrResSearchResource", 255 }, { "LdrShutdownProcess", 0 },
	{ "LdrUnloadAlternateResourceModule", 255 }, { "LdrUnloadDll", 1 }, { "NtAcceptConnectPort", 255 },
	{ "NtAdjustGroupsToken", 255 }, { "NtAdjustPrivilegesToken", 255 }, { "NtAlertThread", 255 },
	{ "NtAlpcAcceptConnectPort", 255 }, { "NtAlpcQueryInformation", 255 },
	{ "NtAssignProcessToJobObject", 255 }, { "NtCancelIoFileEx", 255 }, { "NtCancelTimer", 255 },
	{ "NtClearEvent", 255 }, { "NtClose", 1 }, { "NtCompareTokens", 255 }, { "NtConnectPort", 255 },
	{ "NtCreateDirectoryObject", 255 }, { "NtCreateEvent", 255 }, { "NtCreateFile", 11 },
	{ "NtCreateIoCompletion", 255 }, { "NtCreateJobObject", 255 }, { "NtCreateKey", 255 },
	{ "NtCreateKeyedEvent", 255 }, { "NtCreateMutant", 255 }, { "NtCreateNamedPipeFile", 255 },
	{ "NtCreatePort", 255 }, { "NtCreatePrivateNamespace", 255 }, { "NtCreateProcessEx", 255 },
	{ "NtCreateSection", 7 }, { "NtCreateSemaphore", 255 }, { "NtCreateSymbolicLinkObject", 255 },
	{ "NtCreateThreadEx", 11 }, { "NtCreateTimer", 255 }, { "NtDelayExecution", 2 }, { "NtDeleteFile", 255 },
	{ "NtDeleteKey", 255 }, { "NtDeleteValueKey", 255 }, { "NtDeviceIoControlFile", 255 },
	{ "NtDisplayString", 255 }, { "NtDuplicateObject", 7 }, { "NtDuplicateToken", 255 },
	{ "NtEnumerateKey", 255 }, { "NtEnumerateSystemEnvironmentValuesEx", 255 }, { "NtEnumerateValueKey", 255 },
	{ "NtFilterToken", 255 }, { "NtFlushBuffersFile", 255 }, { "NtFlushInstructionCache", 255 },
	{ "NtFreeVirtualMemory", 4 }, { "NtFsControlFile", 255 }, { "NtGetContextThread", 2 },
	{ "NtGetNextProcess", 255 }, { "NtGetNextThread", 255 }, { "NtImpersonateThread", 255 },
	{ "NtInitiatePowerAction", 255 }, { "NtIsProcessInJob", 255 }, { "NtLoadDriver", 255 },
	{ "NtLoadKeyEx", 255 }, { "NtLockFile", 255 }, { "NtMapViewOfSection", 10 },
	{ "NtOpenDirectoryObject", 255 }, { "NtOpenFile", 6 }, { "NtOpenJobObject", 255 }, { "NtOpenKey", 255 },
	{ "NtOpenMutant", 255 }, { "NtOpenPrivateNamespace", 255 }, { "NtOpenProcess", 4 },
	{ "NtOpenProcessToken", 255 }, { "NtOpenSection", 255 }, { "NtOpenSymbolicLinkObject", 255 },
	{ "NtOpenThread", 255 }, { "NtOpenThreadToken", 255 }, { "NtPowerInformation", 255 },
	{ "NtPrivilegeCheck", 255 }, { "NtPulseEvent", 255 }, { "NtQueryAttributesFile", 255 },
	{ "NtQueryDefaultLocale", 255 }, { "NtQueryDefaultUILanguage", 255 }, { "NtQueryDirectoryFile", 255 },
	{ "NtQueryDirectoryFileEx", 255 }, { "NtQueryDirectoryObject", 255 }, { "NtQueryEaFile", 255 },
	{ "NtQueryEvent", 255 }, { "NtQueryFullAttributesFile", 255 }, { "NtQueryInformationFile", 5 },
	{ "NtQueryInformationJobObject", 255 }, { "NtQueryInformationThread", 5 },
	{ "NtQueryInformationToken", 255 }, { "NtQueryInformationTransaction", 255 },
	{ "NtQueryInstallUILanguage", 255 }, { "NtQueryKey", 255 }, { "NtQueryLicenseValue", 255 },
	{ "NtQueryMutant", 255 }, { "NtQueryObject", 5 }, { "NtQueryOpenSubKeysEx", 255 },
	{ "NtQueryPerformanceCounter", 2 }, { "NtQuerySection", 255 }, { "NtQuerySecurityAttributesToken", 255 },
	{ "NtQuerySecurityObject", 255 }, { "NtQuerySemaphore", 255 }, { "NtQuerySymbolicLinkObject", 255 },
	{ "NtQuerySystemEnvironmentValueEx", 255 }, { "NtQuerySystemInformation", 4 },
	{ "NtQuerySystemInformationEx", 255 }, { "NtQuerySystemTime", 1 }, { "NtQueryTimer", 255 },
	{ "NtQueryTimerResolution", 255 }, { "NtQueryValueKey", 255 }, { "NtQueryVirtualMemory", 6 },
	{ "NtQueryVolumeInformationFile", 255 }, { "NtQueryWnfStateData", 255 }, { "NtQueueApcThread", 255 },
	{ "NtQueueApcThreadEx", 255 }, { "NtReadFile", 9 }, { "NtReadVirtualMemory", 5 },
	{ "NtReleaseKeyedEvent", 255 }, { "NtReleaseSemaphore", 255 }, { "NtRemoveIoCompletion", 255 },
	{ "NtRemoveIoCompletionEx", 255 }, { "NtRemoveProcessDebug", 255 }, { "NtReplyWaitReceivePort", 255 },
	{ "NtRequestWaitReplyPort", 255 }, { "NtResetEvent", 255 }, { "NtResumeProcess", 255 },
	{ "NtResumeThread", 255 }, { "NtSetContextThread", 2 }, { "NtSetEaFile", 255 }, { "NtSetEvent", 255 },
	{ "NtSetEventBoostPriority", 255 }, { "NtSetHighEventPair", 255 }, { "NtSetInformationDebugObject", 255 },
	{ "NtSetInformationFile", 5 }, { "NtSetInformationJobObject", 255 }, { "NtSetInformationKey", 255 },
	{ "NtSetInformationObject", 255 }, { "NtSetInformationProcess", 255 }, { "NtSetInformationThread", 4 },
	{ "NtSetInformationToken", 255 }, { "NtSetLowEventPair", 255 }, { "NtSetSecurityObject", 255 },
	{ "NtSetSystemEnvironmentValueEx", 255 }, { "NtSetSystemInformation", 255 },
	{ "NtSetSystemPowerState", 255 }, { "NtSetTimer", 255 }, { "NtSetTimerEx", 255 }, { "NtSetValueKey", 255 },
	{ "NtShutdownSystem", 255 }, { "NtSuspendProcess", 255 }, { "NtSuspendThread", 255 },
	{ "NtSystemDebugControl", 255 }, { "NtTerminateJobObject", 255 }, { "NtTerminateProcess", 2 },
	{ "NtTerminateThread", 255 }, { "NtTestAlert", 255 }, { "NtTraceControl", 255 },
	{ "NtTranslateFilePath", 255 }, { "NtUnloadDriver", 255 }, { "NtUnloadKey", 255 }, { "NtUnlockFile", 255 },
	{ "NtUnlockVirtualMemory", 255 }, { "NtUnmapViewOfSection", 2 }, { "NtWaitForKeyedEvent", 255 },
	{ "NtWaitForMultipleObjects", 255 }, { "NtWaitForSingleObject", 3 }, { "NtWriteFile", 9 },
	{ "NtWriteVirtualMemory", 5 }, { "RtlAbsoluteToSelfRelativeSD", 255 }, { "RtlAcquirePebLock", 0 },
	{ "RtlAcquireSRWLockExclusive", 255 }, { "RtlAcquireSRWLockShared", 255 },
	{ "RtlAddAccessAllowedAceEx", 255 }, { "RtlAdjustPrivilege", 255 }, { "RtlAnsiStringToUnicodeString", 3 },
	{ "RtlAppendUnicodeStringToString", 255 }, { "RtlAreBitsSet", 255 }, { "RtlCaptureContext", 1 },
	{ "RtlCaptureStackBackTrace", 255 }, { "RtlCheckPortableOperatingSystem", 255 }, { "RtlClearBits", 255 },
	{ "RtlCompareMemory", 255 }, { "RtlCompressBuffer", 255 }, { "RtlConvertSidToUnicodeString", 255 },
	{ "RtlCopySid", 255 }, { "RtlCreateHashTableEx", 255 }, { "RtlCreateHeap", 6 },
	{ "RtlCreateProcessParameters", 255 }, { "RtlCreateProcessParametersEx", 255 },
	{ "RtlCreateProcessReflection", 255 }, { "RtlCreateQueryDebugBuffer", 255 }, { "RtlCreateServiceSid", 255 },
	{ "RtlCreateUnicodeString", 255 }, { "RtlCreateUserProcess", 255 }, { "RtlCreateUserThread", 255 },
	{ "RtlDeleteCriticalSection", 1 }, { "RtlDeleteElementGenericTable", 255 },
	{ "RtlDeregisterWaitEx", 255 }, { "RtlDestroyHeap", 1 }, { "RtlDestroyQueryDebugBuffer", 255 },
	{ "RtlDetermineDosPathNameType_U", 255 }, { "RtlDosPathNameToNtPathName_U", 255 },
	{ "RtlDosPathNameToNtPathName_U_WithStatus", 255 }, { "RtlDowncaseUnicodeChar", 255 },
	{ "RtlDowncaseUnicodeString", 255 }, { "RtlDuplicateUnicodeString", 255 }, { "RtlEncodePointer", 1 },
	{ "RtlEnterCriticalSection", 1 }, { "RtlEqualString", 255 }, { "RtlEqualUnicodeString", 255 },
	{ "RtlExitUserProcess", 1 }, { "RtlExitUserThread", 1 }, { "RtlExpandEnvironmentStrings_U", 255 },
	{ "RtlFindClearBits", 255 }, { "RtlFindClearBitsAndSet", 255 }, { "RtlFindMessage", 255 },
	{ "RtlFindSetBits", 255 }, { "RtlFirstEntrySList", 255 }, { "RtlFormatMessage", 255 },
	{ "RtlFreeAnsiString", 255 }, { "RtlFreeOemString", 255 }, { "RtlFreeUnicodeString", 1 },
	{ "RtlGUIDFromString", 255 }, { "RtlGetCompressionWorkSpaceSize", 255 }, { "RtlGetCurrentPeb", 0 },
	{ "RtlGetCurrentProcessorNumberEx", 255 }, { "RtlGetFullPathName_U", 255 },
	{ "RtlGetFullPathName_UEx", 255 }, { "RtlGetNtVersionNumbers", 255 }, { "RtlGetUnloadEventTraceEx", 255 },
	{ "RtlInitAnsiString", 2 }, { "RtlInitString", 255 }, { "RtlInitUnicodeString", 2 },
	{ "RtlInitUnicodeStringEx", 255 }, { "RtlInitializeCriticalSection", 1 },
	{ "RtlInitializeGenericTable", 255 }, { "RtlInterlockedFlushSList", 255 },
	{ "RtlInterlockedPopEntrySList", 255 }, { "RtlInterlockedPushEntrySList", 255 },
	{ "RtlIpv4AddressToStringExW", 255 }, { "RtlIpv4AddressToStringW", 255 },
	{ "RtlIpv4StringToAddressExW", 255 }, { "RtlIpv4StringToAddressW", 255 },
	{ "RtlIpv6AddressToStringExW", 255 }, { "RtlIpv6AddressToStringW", 255 },
	{ "RtlIpv6StringToAddressExW", 255 }, { "RtlIpv6StringToAddressW", 255 },
	{ "RtlIsParentOfChildAppContainer", 255 }, { "RtlLcidToLocaleName", 255 }, { "RtlLeaveCriticalSection", 1 },
	{ "RtlLengthSid", 255 }, { "RtlLookupElementGenericTableAvl", 255 }, { "RtlLookupFunctionEntry", 3 },
	{ "RtlMakeSelfRelativeSD", 255 }, { "RtlMultiByteToUnicodeN", 255 }, { "RtlMultiByteToUnicodeSize", 255 },
	{ "RtlNtStatusToDosError", 1 }, { "RtlNtStatusToDosErrorNoTeb", 255 }, { "RtlNumberOfSetBits", 255 },
	{ "RtlNumberOfSetBitsEx", 255 }, { "RtlNumberOfSetBitsUlongPtr", 255 }, { "RtlPcToFileHeader", 255 },
	{ "RtlQueryElevationFlags", 255 }, { "RtlQueryEnvironmentVariable", 255 },
	{ "RtlQueryHeapInformation", 255 }, { "RtlQueryPackageClaims", 255 }, { "RtlQueryPerformanceCounter", 255 },
	{ "RtlQueryPerformanceFrequency", 255 }, { "RtlQueryProcessDebugInformation", 255 },
	{ "RtlQueueApcWow64Thread", 255 }, { "RtlRaiseStatus", 255 }, { "RtlRandom", 1 }, { "RtlRandomEx", 1 },
	{ "RtlReAllocateHeap", 4 }, { "RtlRegisterWait", 255 }, { "RtlReleasePebLock", 0 },
	{ "RtlReleaseRelativeName", 255 }, { "RtlReleaseSRWLockExclusive", 255 },
	{ "RtlReleaseSRWLockShared", 255 }, { "RtlReportException", 255 }, { "RtlRunOnceBeginInitialize", 255 },
	{ "RtlSelfRelativeToAbsoluteSD2", 255 }, { "RtlSetBits", 255 }, { "RtlSetCurrentDirectory_U", 255 },
	{ "RtlSetEnvironmentVar", 255 }, { "RtlSetEnvironmentVariable", 255 }, { "RtlSetHeapInformation", 255 },
	{ "RtlSetLastWin32Error", 1 }, { "RtlSizeHeap", 3 }, { "RtlStringFromGUID", 255 },
	{ "RtlSystemTimeToLocalTime", 255 }, { "RtlTestBit", 255 }, { "RtlTimeFieldsToTime", 255 },
	{ "RtlTimeToSecondsSince1970", 255 }, { "RtlTimeToSecondsSince1980", 255 }, { "RtlTimeToTimeFields", 255 },
	{ "RtlUTF8ToUnicodeN", 255 }, { "RtlUnicodeStringToAnsiString", 3 }, { "RtlUnicodeToMultiByteN", 255 },
	{ "RtlUnicodeToMultiByteSize", 255 }, { "RtlUnicodeToUTF8N", 255 }, { "RtlUnwind", 4 },
	{ "RtlUnwindEx", 255 }, { "RtlUpcaseUnicodeChar", 255 }, { "RtlUpcaseUnicodeString", 255 },
	{ "RtlUpcaseUnicodeStringToOemString", 255 }, { "RtlValidAcl", 255 },
	{ "RtlValidRelativeSecurityDescriptor", 255 }, { "RtlValidSid", 255 }, { "RtlValidateHeap", 255 },
	{ "RtlVirtualUnwind", 8 }, { "RtlWaitOnAddress", 255 }, { "TpAllocAlpcCompletion", 255 },
	{ "TpAllocIoCompletion", 255 }, { "TpAllocPool", 255 }, { "TpAllocTimer", 255 }, { "TpAllocWait", 255 },
	{ "TpAllocWork", 255 }, { "TpCallbackMayRunLong", 255 }, { "TpCancelAsyncIoOperation", 255 },
	{ "TpPostWork", 255 }, { "TpReleaseAlpcCompletion", 255 }, { "TpReleaseIoCompletion", 255 },
	{ "TpReleasePool", 255 }, { "TpReleaseTimer", 255 }, { "TpReleaseWait", 255 }, { "TpReleaseWork", 255 },
	{ "TpSetPoolMaxThreads", 255 }, { "TpSetPoolMinThreads", 255 }, { "TpSetTimer", 255 }, { "TpSetWait", 255 },
	{ "TpSimpleTryPost", 255 }, { "TpStartAsyncIoOperation", 255 }, { "TpWaitForAlpcCompletion", 255 },
	{ "TpWaitForIoCompletion", 255 }, { "TpWaitForTimer", 255 }, { "TpWaitForWait", 255 },
	{ "TpWaitForWork", 255 }, { "VerSetConditionMask", 255 }, { "WinSqmAddToStream", 255 },
	{ "WinSqmAddToStreamEx", 255 }, { "WinSqmIncrementDWORD", 255 }, { "WinSqmIsOptedIn", 255 },
	{ "WinSqmSetDWORD", 255 }, { "ZwOpenSymbolicLinkObject", 255 }, { "ZwQueryAttributesFile", 255 },
	{ "ZwQueryInformationFile", 255 }, { "ZwQueryInformationProcess", 5 }, { "ZwQuerySystemInformation", 4 },
	{ "ZwQueryWnfStateData", 255 }, { "ZwResumeThread", 255 }, { "ZwSetInformationFile", 255 },
	{ "ZwSetInformationThread", 4 }, { "ZwSetValueKey", 255 }, { "ZwWaitForSingleObject", 255 },
	{ "__C_specific_handler", 255 }, { "__chkstk", 255 }, { "_allshl", 255 }, { "_aulldiv", 255 },
	{ "_aullshr", 255 }, { "_chkstk", 255 }, { "_local_unwind", 255 }, { "_snprintf", 255 },
	{ "_snwprintf", 255 }, { "_stricmp", 255 }, { "atoi", 255 }, { "cos", 255 }, { "floor", 255 },
	{ "isalpha", 255 }, { "iswalpha", 255 }, { "iswdigit", 255 }, { "iswspace", 255 }, { "memcmp", 255 },
	{ "memcpy", 255 }, { "memmove", 255 }, { "memset", 255 }, { "sin", 255 }, { "sscanf", 255 },
	{ "strchr", 255 }, { "strcmp", 255 }, { "strlen", 255 }, { "strncpy", 255 }, { "strrchr", 255 },
	{ "strstr", 255 }, { "swprintf", 255 }, { "tolower", 255 }, { "wcschr", 255 }, { "wcscmp", 255 },
	{ "wcscpy", 255 }, { "wcslen", 255 }, { "wcsncmp", 255 }, { "wcsncpy", 255 }, { "wcsstr", 255 },
	{ "wcstoul", 255 },
};

static const struct kgenome_emu_win_name names_user32[] = {
	{ "ActivateKeyboardLayout", 255 }, { "AddClipboardFormatListener", 255 }, { "AdjustWindowRect", 255 },
	{ "AdjustWindowRectEx", 255 }, { "AllowSetForegroundWindow", 255 }, { "AnimateWindow", 255 },
	{ "AnyPopup", 255 }, { "AppendMenuA", 255 }, { "AppendMenuW", 255 }, { "ArrangeIconicWindows", 255 },
	{ "AttachThreadInput", 255 }, { "BeginDeferWindowPos", 255 }, { "BeginPaint", 255 }, { "BlockInput", 1 },
	{ "BringWindowToTop", 255 }, { "BroadcastSystemMessage", 255 }, { "CallNextHookEx", 255 },
	{ "CallWindowProcA", 255 }, { "CallWindowProcW", 255 }, { "ChangeClipboardChain", 255 },
	{ "ChangeDisplaySettingsA", 255 }, { "ChangeDisplaySettingsExW", 255 }, { "ChangeDisplaySettingsW", 255 },
	{ "ChangeMenuW", 255 }, { "ChangeWindowMessageFilter", 255 }, { "ChangeWindowMessageFilterEx", 255 },
	{ "CharLowerA", 1 }, { "CharLowerBuffA", 255 }, { "CharLowerBuffW", 255 }, { "CharLowerW", 1 },
	{ "CharNextA", 255 }, { "CharNextExA", 255 }, { "CharNextW", 255 }, { "CharPrevA", 255 },
	{ "CharPrevExA", 255 }, { "CharPrevW", 255 }, { "CharToOemA", 255 }, { "CharToOemBuffA", 255 },
	{ "CharToOemW", 255 }, { "CharUpperA", 1 }, { "CharUpperBuffA", 255 }, { "CharUpperBuffW", 255 },
	{ "CharUpperW", 1 }, { "CheckDlgButton", 255 }, { "CheckMenuItem", 255 }, { "CheckMenuRadioItem", 255 },
	{ "CheckRadioButton", 255 }, { "ChildWindowFromPoint", 255 }, { "ChildWindowFromPointEx", 255 },
	{ "ClientToScreen", 255 }, { "ClipCursor", 255 }, { "CloseClipboard", 255 }, { "CloseDesktop", 255 },
	{ "CloseGestureInfoHandle", 255 }, { "CloseTouchInputHandle", 255 }, { "CloseWindow", 255 },
	{ "CloseWindowStation", 255 }, { "CopyAcceleratorTableA", 255 }, { "CopyAcceleratorTableW", 255 },
	{ "CopyIcon", 255 }, { "CopyImage", 255 }, { "CopyRect", 255 }, { "CountClipboardFormats", 255 },
	{ "CreateAcceleratorTableA", 255 }, { "CreateAcceleratorTableW", 255 }, { "CreateCaret", 255 },
	{ "CreateCursor", 255 }, { "CreateDesktopA", 255 }, { "CreateDesktopW", 255 },
	{ "CreateDialogIndirectParamA", 255 }, { "CreateDialogIndirectParamW", 255 }, { "CreateDialogParamA", 255 },
	{ "CreateDialogParamW", 255 }, { "CreateIcon", 255 }, { "CreateIconFromResource", 255 },
	{ "CreateIconFromResourceEx", 255 }, { "CreateIconIndirect", 255 }, { "CreateMDIWindowA", 255 },
	{ "CreateMDIWindowW", 255 }, { "CreateMenu", 255 }, { "CreatePopupMenu", 255 }, { "CreateWindowExA", 255 },
	{ "CreateWindowExW", 255 }, { "DdeAccessData", 255 }, { "DdeClientTransaction", 255 },
	{ "DdeCmpStringHandles", 255 }, { "DdeConnect", 255 }, { "DdeCreateDataHandle", 255 },
	{ "DdeCreateStringHandleA", 255 }, { "DdeCreateStringHandleW", 255 }, { "DdeDisconnect", 255 },
	{ "DdeFreeDataHandle", 255 }, { "DdeFreeStringHandle", 255 }, { "DdeGetData", 255 },
	{ "DdeGetLastError", 255 }, { "DdeInitializeA", 255 }, { "DdeInitializeW", 255 }, { "DdeNameService", 255 },
	{ "DdePostAdvise", 255 }, { "DdeQueryConvInfo", 255 }, { "DdeQueryStringA", 255 },
	{ "DdeQueryStringW", 255 }, { "DdeSetUserHandle", 255 }, { "DdeUnaccessData", 255 },
	{ "DdeUninitialize", 255 }, { "DefDlgProcA", 255 }, { "DefDlgProcW", 255 }, { "DefFrameProcA", 255 },
	{ "DefFrameProcW", 255 }, { "DefMDIChildProcA", 255 }, { "DefMDIChildProcW", 255 },
	{ "DefWindowProcA", 255 }, { "DefWindowProcW", 255 }, { "DeferWindowPos", 255 }, { "DeleteMenu", 255 },
	{ "DestroyAcceleratorTable", 255 }, { "DestroyCaret", 255 }, { "DestroyCursor", 255 },
	{ "DestroyIcon", 255 }, { "DestroyMenu", 255 }, { "DestroyWindow", 1 }, { "DialogBoxIndirectParamA", 255 },
	{ "DialogBoxIndirectParamW", 255 }, { "DialogBoxParamA", 255 }, { "DialogBoxParamW", 255 },
	{ "DispatchMessageA", 1 }, { "DispatchMessageW", 1 }, { "DlgDirListA", 255 },
	{ "DlgDirListComboBoxA", 255 }, { "DlgDirSelectComboBoxExA", 255 }, { "DlgDirSelectExA", 255 },
	{ "DragDetect", 255 }, { "DrawAnimatedRects", 255 }, { "DrawCaption", 255 }, { "DrawEdge", 255 },
	{ "DrawFocusRect", 255 }, { "DrawFrameControl", 255 }, { "DrawIcon", 255 }, { "DrawIconEx", 255 },
	{ "DrawMenuBar", 255 }, { "DrawStateA", 255 }, { "DrawStateW", 255 }, { "DrawTextA", 255 },
	{ "DrawTextExA", 255 }, { "DrawTextExW", 255 }, { "DrawTextW", 255 }, { "EmptyClipboard", 255 },
	{ "EnableMenuItem", 255 }, { "EnableScrollBar", 255 }, { "EnableWindow", 255 },
	{ "EndDeferWindowPos", 255 }, { "EndDialog", 255 }, { "EndMenu", 255 }, { "EndPaint", 255 },
	{ "EnumChildWindows", 3 }, { "EnumClipboardFormats", 255 }, { "EnumDesktopWindows", 255 },
	{ "EnumDesktopsA", 255 }, { "EnumDesktopsW", 255 }, { "EnumDisplayDevicesA", 255 },
	{ "EnumDisplayDevicesW", 255 }, { "EnumDisplayMonitors", 255 }, { "EnumDisplaySettingsA", 255 },
	{ "EnumDisplaySettingsW", 255 }, { "EnumPropsA", 255 }, { "EnumPropsExW", 255 }, { "EnumPropsW", 255 },
	{ "EnumThreadWindows", 255 }, { "EnumWindowStationsW", 255 }, { "EnumWindows", 2 }, { "EqualRect", 255 },
	{ "ExcludeUpdateRgn", 255 }, { "ExitWindowsEx", 255 }, { "FillRect", 255 }, { "FindWindowA", 2 },
	{ "FindWindowExA", 4 }, { "FindWindowExW", 4 }, { "FindWindowW", 2 }, { "FlashWindow", 255 },
	{ "FlashWindowEx", 255 }, { "FrameRect", 255 }, { "FreeDDElParam", 255 }, { "GetActiveWindow", 255 },
	{ "GetAltTabInfoW", 255 }, { "GetAncestor", 255 }, { "GetAsyncKeyState", 1 }, { "GetCapture", 255 },
	{ "GetCaretBlinkTime", 255 }, { "GetCaretPos", 255 }, { "GetClassInfoA", 255 }, { "GetClassInfoExA", 255 },
	{ "GetClassInfoExW", 255 }, { "GetClassInfoW", 255 }, { "GetClassLongA", 255 }, { "GetClassLongPtrA", 255 },
	{ "GetClassLongPtrW", 255 }, { "GetClassLongW", 255 }, { "GetClassNameA", 3 }, { "GetClassNameW", 3 },
	{ "GetClassWord", 255 }, { "GetClientRect", 2 }, { "GetClipCursor", 255 }, { "GetClipboardData", 255 },
	{ "GetClipboardFormatNameA", 255 }, { "GetClipboardFormatNameW", 255 }, { "GetClipboardOwner", 255 },
	{ "GetClipboardSequenceNumber", 255 }, { "GetClipboardViewer", 255 }, { "GetComboBoxInfo", 255 },
	{ "GetCursor", 255 }, { "GetCursorInfo", 255 }, { "GetCursorPos", 1 }, { "GetDC", 1 }, { "GetDCEx", 255 },
	{ "GetDesktopWindow", 0 }, { "GetDialogBaseUnits", 255 }, { "GetDlgCtrlID", 255 }, { "GetDlgItem", 255 },
	{ "GetDlgItemInt", 255 }, { "GetDlgItemTextA", 255 }, { "GetDlgItemTextW", 255 },
	{ "GetDoubleClickTime", 255 }, { "GetDpiForWindow", 255 }, { "GetFocus", 255 },
	{ "GetForegroundWindow", 0 }, { "GetGUIThreadInfo", 255 }, { "GetGestureInfo", 255 },
	{ "GetGuiResources", 255 }, { "GetIconInfo", 255 }, { "GetInputState", 255 }, { "GetKBCodePage", 255 },
	{ "GetKeyNameTextA", 255 }, { "GetKeyNameTextW", 255 }, { "GetKeyState", 1 }, { "GetKeyboardLayout", 1 },
	{ "GetKeyboardLayoutList", 255 }, { "GetKeyboardLayoutNameA", 255 }, { "GetKeyboardLayoutNameW", 255 },
	{ "GetKeyboardState", 1 }, { "GetKeyboardType", 255 }, { "GetLastActivePopup", 255 },
	{ "GetLastInputInfo", 1 }, { "GetLayeredWindowAttributes", 255 }, { "GetListBoxInfo", 255 },
	{ "GetMenu", 255 }, { "GetMenuBarInfo", 255 }, { "GetMenuCheckMarkDimensions", 255 },
	{ "GetMenuContextHelpId", 255 }, { "GetMenuDefaultItem", 255 }, { "GetMenuInfo", 255 },
	{ "GetMenuItemCount", 255 }, { "GetMenuItemID", 255 }, { "GetMenuItemInfoA", 255 },
	{ "GetMenuItemInfoW", 255 }, { "GetMenuItemRect", 255 }, { "GetMenuState", 255 }, { "GetMenuStringA", 255 },
	{ "GetMenuStringW", 255 }, { "GetMessageA", 4 }, { "GetMessageExtraInfo", 255 }, { "GetMessagePos", 255 },
	{ "GetMessageTime", 255 }, { "GetMessageW", 4 }, { "GetMonitorInfoA", 255 }, { "GetMonitorInfoW", 255 },
	{ "GetNextDlgGroupItem", 255 }, { "GetNextDlgTabItem", 255 }, { "GetOpenClipboardWindow", 255 },
	{ "GetParent", 1 }, { "GetPointerInfo", 255 }, { "GetProcessDefaultLayout", 255 },
	{ "GetProcessWindowStation", 255 }, { "GetPropA", 255 }, { "GetPropW", 255 }, { "GetQueueStatus", 255 },
	{ "GetRawInputData", 255 }, { "GetRawInputDeviceInfoW", 255 }, { "GetRawInputDeviceList", 255 },
	{ "GetScrollBarInfo", 255 }, { "GetScrollInfo", 255 }, { "GetScrollPos", 255 }, { "GetScrollRange", 255 },
	{ "GetShellWindow", 0 }, { "GetSubMenu", 255 }, { "GetSysColor", 255 }, { "GetSysColorBrush", 255 },
	{ "GetSystemMenu", 255 }, { "GetSystemMetrics", 1 }, { "GetTabbedTextExtentA", 255 },
	{ "GetTabbedTextExtentW", 255 }, { "GetThreadDesktop", 255 }, { "GetTopWindow", 1 },
	{ "GetTouchInputInfo", 255 }, { "GetUpdateRect", 255 }, { "GetUpdateRgn", 255 },
	{ "GetUserObjectInformationA", 255 }, { "GetUserObjectInformationW", 255 },
	{ "GetUserObjectSecurity", 255 }, { "GetWindow", 2 }, { "GetWindowContextHelpId", 255 },
	{ "GetWindowDC", 255 }, { "GetWindowInfo", 255 }, { "GetWindowLongA", 255 }, { "GetWindowLongPtrA", 255 },
	{ "GetWindowLongPtrW", 255 }, { "GetWindowLongW", 255 }, { "GetWindowPlacement", 255 },
	{ "GetWindowRect", 2 }, { "GetWindowRgn", 255 }, { "GetWindowRgnBox", 255 }, { "GetWindowTextA", 3 },
	{ "GetWindowTextLengthA", 255 }, { "GetWindowTextLengthW", 255 }, { "GetWindowTextW", 3 },
	{ "GetWindowThreadProcessId", 2 }, { "GrayStringA", 255 }, { "GrayStringW", 255 }, { "HideCaret", 255 },
	{ "HiliteMenuItem", 255 }, { "InSendMessage", 255 }, { "InflateRect", 255 }, { "InsertMenuA", 255 },
	{ "InsertMenuItemA", 255 }, { "InsertMenuItemW", 255 }, { "InsertMenuW", 255 },
	{ "InternalGetWindowText", 255 }, { "IntersectRect", 255 }, { "InvalidateRect", 255 },
	{ "InvalidateRgn", 255 }, { "InvertRect", 255 }, { "IsCharAlphaA", 255 }, { "IsCharAlphaNumericA", 255 },
	{ "IsCharAlphaNumericW", 255 }, { "IsCharAlphaW", 255 }, { "IsCharLowerA", 255 }, { "IsCharLowerW", 255 },
	{ "IsCharUpperA", 255 }, { "IsCharUpperW", 255 }, { "IsChild", 255 }, { "IsClipboardFormatAvailable", 255 },
	{ "IsDialogMessageA", 255 }, { "IsDialogMessageW", 255 }, { "IsDlgButtonChecked", 255 },
	{ "IsGUIThread", 255 }, { "IsHungAppWindow", 255 }, { "IsIconic", 255 }, { "IsMenu", 255 },
	{ "IsProcessDPIAware", 255 }, { "IsRectEmpty", 255 }, { "IsWinEventHookInstalled", 255 }, { "IsWindow", 1 },
	{ "IsWindowEnabled", 255 }, { "IsWindowUnicode", 255 }, { "IsWindowVisible", 1 }, { "IsWow64Message", 255 },
	{ "IsZoomed", 255 }, { "KillTimer", 255 }, { "LoadAcceleratorsA", 255 }, { "LoadAcceleratorsW", 255 },
	{ "LoadBitmapA", 255 }, { "LoadBitmapW", 255 }, { "LoadCursorA", 2 }, { "LoadCursorFromFileA", 255 },
	{ "LoadCursorW", 255 }, { "LoadIconA", 2 }, { "LoadIconW", 255 }, { "LoadImageA", 6 }, { "LoadImageW", 6 },
	{ "LoadKeyboardLayoutA", 255 }, { "LoadKeyboardLayoutW", 255 }, { "LoadMenuA", 255 },
	{ "LoadMenuIndirectA", 255 }, { "LoadMenuIndirectW", 255 }, { "LoadMenuW", 255 }, { "LoadStringA", 4 },
	{ "LoadStringW", 4 }, { "LockWindowUpdate", 255 }, { "LockWorkStation", 255 },
	{ "LookupIconIdFromDirectoryEx", 255 }, { "MapDialogRect", 255 }, { "MapVirtualKeyA", 255 },
	{ "MapVirtualKeyExA", 255 }, { "MapVirtualKeyExW", 255 }, { "MapVirtualKeyW", 255 },
	{ "MapWindowPoints", 255 }, { "MenuItemFromPoint", 255 }, { "MessageBeep", 255 }, { "MessageBoxA", 4 },
	{ "MessageBoxExA", 5 }, { "MessageBoxIndirectA", 255 }, { "MessageBoxIndirectW", 255 },
	{ "MessageBoxW", 4 }, { "ModifyMenuA", 255 }, { "ModifyMenuW", 255 }, { "MonitorFromPoint", 255 },
	{ "MonitorFromRect", 255 }, { "MonitorFromWindow", 255 }, { "MoveWindow", 255 },
	{ "MsgWaitForMultipleObjects", 255 }, { "MsgWaitForMultipleObjectsEx", 255 }, { "NotifyWinEvent", 255 },
	{ "OemToCharA", 255 }, { "OemToCharBuffA", 255 }, { "OffsetRect", 255 }, { "OpenClipboard", 255 },
	{ "OpenDesktopA", 255 }, { "OpenDesktopW", 255 }, { "OpenIcon", 255 }, { "OpenInputDesktop", 255 },
	{ "OpenWindowStationW", 255 }, { "PackDDElParam", 255 }, { "PeekMessageA", 5 }, { "PeekMessageW", 5 },
	{ "PostMessageA", 4 }, { "PostMessageW", 4 }, { "PostQuitMessage", 255 }, { "PostThreadMessageA", 255 },
	{ "PostThreadMessageW", 255 }, { "PrintWindow", 255 }, { "PrivateExtractIconsW", 255 }, { "PtInRect", 255 },
	{ "RealChildWindowFromPoint", 255 }, { "RealGetWindowClassA", 255 }, { "RealGetWindowClassW", 255 },
	{ "RedrawWindow", 255 }, { "RegisterClassA", 255 }, { "RegisterClassExA", 255 },
	{ "RegisterClassExW", 255 }, { "RegisterClassW", 255 }, { "RegisterClipboardFormatA", 255 },
	{ "RegisterClipboardFormatW", 255 }, { "RegisterDeviceNotificationA", 255 },
	{ "RegisterDeviceNotificationW", 255 }, { "RegisterHotKey", 255 },
	{ "RegisterPowerSettingNotification", 255 }, { "RegisterRawInputDevices", 255 },
	{ "RegisterSuspendResumeNotification", 255 }, { "RegisterTouchWindow", 255 },
	{ "RegisterWindowMessageA", 255 }, { "RegisterWindowMessageW", 255 }, { "ReleaseCapture", 255 },
	{ "ReleaseDC", 2 }, { "RemoveClipboardFormatListener", 255 }, { "RemoveMenu", 255 }, { "RemovePropA", 255 },
	{ "RemovePropW", 255 }, { "ReplyMessage", 255 }, { "ReuseDDElParam", 255 }, { "ScreenToClient", 255 },
	{ "ScrollDC", 255 }, { "ScrollWindow", 255 }, { "ScrollWindowEx", 255 }, { "SendDlgItemMessageA", 255 },
	{ "SendDlgItemMessageW", 255 }, { "SendInput", 255 }, { "SendMessageA", 4 },
	{ "SendMessageCallbackA", 255 }, { "SendMessageTimeoutA", 255 }, { "SendMessageTimeoutW", 255 },
	{ "SendMessageW", 4 }, { "SendNotifyMessageA", 255 }, { "SendNotifyMessageW", 255 },
	{ "SetActiveWindow", 255 }, { "SetCapture", 255 }, { "SetCaretPos", 255 }, { "SetClassLongA", 255 },
	{ "SetClassLongPtrA", 255 }, { "SetClassLongPtrW", 255 }, { "SetClassLongW", 255 },
	{ "SetClipboardData", 255 }, { "SetClipboardViewer", 255 }, { "SetCursor", 255 }, { "SetCursorPos", 2 },
	{ "SetDlgItemInt", 255 }, { "SetDlgItemTextA", 255 }, { "SetDlgItemTextW", 255 }, { "SetFocus", 255 },
	{ "SetForegroundWindow", 255 }, { "SetGestureConfig", 255 }, { "SetKeyboardState", 255 },
	{ "SetLastErrorEx", 255 }, { "SetLayeredWindowAttributes", 255 }, { "SetMenu", 255 },
	{ "SetMenuContextHelpId", 255 }, { "SetMenuDefaultItem", 255 }, { "SetMenuInfo", 255 },
	{ "SetMenuItemBitmaps", 255 }, { "SetMenuItemInfoA", 255 }, { "SetMenuItemInfoW", 255 },
	{ "SetMessageExtraInfo", 255 }, { "SetParent", 255 }, { "SetProcessDPIAware", 255 },
	{ "SetProcessDefaultLayout", 255 }, { "SetProcessDpiAwarenessContext", 255 },
	{ "SetProcessWindowStation", 255 }, { "SetPropA", 255 }, { "SetPropW", 255 }, { "SetRect", 255 },
	{ "SetRectEmpty", 255 }, { "SetScrollInfo", 255 }, { "SetScrollPos", 255 }, { "SetScrollRange", 255 },
	{ "SetSysColors", 255 }, { "SetSystemCursor", 255 }, { "SetThreadDesktop", 255 }, { "SetTimer", 255 },
	{ "SetUserObjectInformationW", 255 }, { "SetUserObjectSecurity", 255 }, { "SetWinEventHook", 255 },
	{ "SetWindowContextHelpId", 255 }, { "SetWindowDisplayAffinity", 255 }, { "SetWindowLongA", 255 },
	{ "SetWindowLongPtrA", 255 }, { "SetWindowLongPtrW", 255 }, { "SetWindowLongW", 255 },
	{ "SetWindowPlacement", 255 }, { "SetWindowPos", 255 }, { "SetWindowRgn", 255 }, { "SetWindowTextA", 255 },
	{ "SetWindowTextW", 255 }, { "SetWindowsHookExA", 255 }, { "SetWindowsHookExW", 255 }, { "ShowCaret", 255 },
	{ "ShowCursor", 255 }, { "ShowOwnedPopups", 255 }, { "ShowScrollBar", 255 }, { "ShowWindow", 2 },
	{ "ShowWindowAsync", 255 }, { "ShutdownBlockReasonCreate", 255 }, { "ShutdownBlockReasonDestroy", 255 },
	{ "SubtractRect", 255 }, { "SwapMouseButton", 255 }, { "SwitchDesktop", 255 },
	{ "SystemParametersInfoA", 4 }, { "SystemParametersInfoW", 4 }, { "TabbedTextOutA", 255 },
	{ "TabbedTextOutW", 255 }, { "ToAscii", 255 }, { "ToAsciiEx", 255 }, { "ToUnicode", 255 },
	{ "ToUnicodeEx", 255 }, { "TrackMouseEvent", 255 }, { "TrackPopupMenu", 255 }, { "TrackPopupMenuEx", 255 },
	{ "TranslateAccelerator", 255 }, { "TranslateAcceleratorA", 255 }, { "TranslateAcceleratorW", 255 },
	{ "TranslateMDISysAccel", 255 }, { "TranslateMessage", 1 }, { "UnhookWinEvent", 255 },
	{ "UnhookWindowsHookEx", 255 }, { "UnionRect", 255 }, { "UnpackDDElParam", 255 },
	{ "UnregisterClassA", 255 }, { "UnregisterClassW", 255 }, { "UnregisterDeviceNotification", 255 },
	{ "UnregisterHotKey", 255 }, { "UnregisterPowerSettingNotification", 255 },
	{ "UnregisterTouchWindow", 255 }, { "UpdateLayeredWindow", 255 }, { "UpdateWindow", 255 },
	{ "ValidateRect", 255 }, { "ValidateRgn", 255 }, { "VkKeyScanA", 255 }, { "VkKeyScanExA", 255 },
	{ "VkKeyScanExW", 255 }, { "VkKeyScanW", 255 }, { "WaitForInputIdle", 255 }, { "WaitMessage", 255 },
	{ "WinHelpA", 255 }, { "WinHelpW", 255 }, { "WindowFromDC", 255 }, { "WindowFromPoint", 255 },
	{ "keybd_event", 255 }, { "mouse_event", 255 },
};

static const struct kgenome_emu_win_name names_advapi32[] = {
	{ "A_SHAFinal", 255 }, { "A_SHAInit", 255 }, { "A_SHAUpdate", 255 }, { "AbortSystemShutdownW", 255 },
	{ "AccessCheck", 255 }, { "AddAccessAllowedAce", 255 }, { "AddAce", 255 }, { "AdjustTokenGroups", 255 },
	{ "AdjustTokenPrivileges", 6 }, { "AllocateAndInitializeSid", 11 }, { "BackupEventLogW", 255 },
	{ "BuildSecurityDescriptorW", 255 }, { "BuildTrusteeWithSidW", 255 }, { "ChangeServiceConfig2A", 255 },
	{ "ChangeServiceConfig2W", 255 }, { "ChangeServiceConfigA", 255 }, { "ChangeServiceConfigW", 255 },
	{ "CheckTokenMembership", 3 }, { "ClearEventLogW", 255 }, { "CloseEventLog", 1 },
	{ "CloseServiceHandle", 1 }, { "ControlService", 3 }, { "ControlTraceW", 255 },
	{ "ConvertSecurityDescriptorToStringSecurityDescriptorW", 255 }, { "ConvertSidToStringSidW", 2 },
	{ "ConvertStringSecurityDescriptorToSecurityDescriptorW", 255 }, { "ConvertStringSidToSidW", 2 },
	{ "CopySid", 3 }, { "CreateProcessAsUserA", 11 }, { "CreateProcessAsUserW", 11 },
	{ "CreateProcessWithLogonW", 11 }, { "CreateProcessWithTokenW", 9 }, { "CreateRestrictedToken", 255 },
	{ "CreateServiceA", 13 }, { "CreateServiceW", 13 }, { "CreateWellKnownSid", 255 }, { "CredDeleteW", 255 },
	{ "CredEnumerateA", 255 }, { "CredEnumerateW", 255 }, { "CredFree", 255 },
	{ "CredIsMarshaledCredentialW", 255 }, { "CredReadW", 255 }, { "CredUnmarshalCredentialW", 255 },
	{ "CredWriteW", 255 }, { "CryptAcquireContextA", 5 }, { "CryptAcquireContextW", 5 },
	{ "CryptContextAddRef", 255 }, { "CryptCreateHash", 5 }, { "CryptDecrypt", 6 }, { "CryptDeriveKey", 5 },
	{ "CryptDestroyHash", 1 }, { "CryptDestroyKey", 1 }, { "CryptDuplicateKey", 255 }, { "CryptEncrypt", 7 },
	{ "CryptEnumProviderTypesA", 255 }, { "CryptEnumProviderTypesW", 255 }, { "CryptEnumProvidersA", 255 },
	{ "CryptEnumProvidersW", 255 }, { "CryptExportKey", 6 }, { "CryptGenKey", 4 }, { "CryptGenRandom", 3 },
	{ "CryptGetDefaultProviderW", 255 }, { "CryptGetHashParam", 5 }, { "CryptGetKeyParam", 255 },
	{ "CryptGetProvParam", 255 }, { "CryptGetUserKey", 255 }, { "CryptHashData", 4 }, { "CryptImportKey", 6 },
	{ "CryptReleaseContext", 2 }, { "CryptSetHashParam", 255 }, { "CryptSetKeyParam", 255 },
	{ "CryptSetProvParam", 255 }, { "CryptSignHashW", 255 }, { "CryptVerifySignatureA", 6 },
	{ "DecryptFileA", 255 }, { "DecryptFileW", 255 }, { "DeleteAce", 255 }, { "DeleteService", 1 },
	{ "DeregisterEventSource", 1 }, { "DuplicateToken", 3 }, { "DuplicateTokenEx", 6 },
	{ "EnableTraceEx2", 255 }, { "EnumDependentServicesA", 255 }, { "EnumDependentServicesW", 255 },
	{ "EnumServicesStatusExA", 255 }, { "EnumServicesStatusExW", 255 }, { "EnumServicesStatusW", 255 },
	{ "EnumerateTraceGuidsEx", 255 }, { "EqualSid", 2 }, { "EventEnabled", 2 }, { "EventRegister", 4 },
	{ "EventSetInformation", 255 }, { "EventUnregister", 1 }, { "EventWrite", 5 },
	{ "EventWriteTransfer", 255 }, { "FreeSid", 1 }, { "GetAce", 255 }, { "GetAclInformation", 255 },
	{ "GetCurrentHwProfileA", 1 }, { "GetCurrentHwProfileW", 1 }, { "GetEffectiveRightsFromAclW", 255 },
	{ "GetFileSecurityA", 5 }, { "GetFileSecurityW", 5 }, { "GetInheritanceSourceW", 255 },
	{ "GetLengthSid", 1 }, { "GetNamedSecurityInfoA", 255 }, { "GetNamedSecurityInfoW", 255 },
	{ "GetNumberOfEventLogRecords", 255 }, { "GetSecurityDescriptorControl", 255 },
	{ "GetSecurityDescriptorDacl", 255 }, { "GetSecurityDescriptorLength", 255 },
	{ "GetSecurityDescriptorOwner", 3 }, { "GetSecurityDescriptorSacl", 255 }, { "GetSecurityInfo", 255 },
	{ "GetSidIdentifierAuthority", 255 }, { "GetSidSubAuthority", 255 }, { "GetSidSubAuthorityCount", 255 },
	{ "GetTokenInformation", 5 }, { "GetUserNameA", 2 }, { "GetUserNameW", 2 },
	{ "GetWindowsAccountDomainSid", 255 }, { "ImpersonateAnonymousToken", 255 },
	{ "ImpersonateLoggedOnUser", 1 }, { "ImpersonateNamedPipeClient", 255 }, { "ImpersonateSelf", 255 },
	{ "InitializeAcl", 255 }, { "InitializeSecurityDescriptor", 2 }, { "InitiateShutdownW", 255 },
	{ "InitiateSystemShutdownA", 255 }, { "InitiateSystemShutdownExW", 255 }, { "IsTextUnicode", 3 },
	{ "IsValidSecurityDescriptor", 255 }, { "IsValidSid", 1 }, { "IsWellKnownSid", 255 },
	{ "LockServiceDatabase", 255 }, { "LogonUserA", 6 }, { "LogonUserW", 6 }, { "LookupAccountNameA", 7 },
	{ "LookupAccountNameW", 255 }, { "LookupAccountSidA", 7 }, { "LookupAccountSidW", 7 },
	{ "LookupPrivilegeNameA", 255 }, { "LookupPrivilegeNameW", 255 }, { "LookupPrivilegeValueA", 3 },
	{ "LookupPrivilegeValueW", 3 }, { "LsaAddAccountRights", 255 }, { "LsaClose", 255 },
	{ "LsaEnumerateAccountRights", 255 }, { "LsaEnumerateAccounts", 255 }, { "LsaEnumeratePrivileges", 255 },
	{ "LsaEnumeratePrivilegesOfAccount", 255 }, { "LsaEnumerateTrustedDomainsEx", 255 },
	{ "LsaFreeMemory", 255 }, { "LsaGetUserName", 255 }, { "LsaLookupNames2", 255 },
	{ "LsaLookupPrivilegeDisplayName", 255 }, { "LsaLookupPrivilegeName", 255 },
	{ "LsaLookupPrivilegeValue", 255 }, { "LsaLookupSids", 255 }, { "LsaNtStatusToWinError", 255 },
	{ "LsaOpenAccount", 255 }, { "LsaOpenPolicy", 255 }, { "LsaOpenSecret", 255 },
	{ "LsaQueryInformationPolicy", 255 }, { "LsaQuerySecret", 255 }, { "LsaQuerySecurityObject", 255 },
	{ "LsaQueryTrustedDomainInfoByName", 255 }, { "LsaRetrievePrivateData", 255 },
	{ "LsaSetSecurityObject", 255 }, { "MakeAbsoluteSD", 255 }, { "MakeSelfRelativeSD", 255 },
	{ "MapGenericMask", 255 }, { "OpenEventLogW", 255 }, { "OpenProcessToken", 3 }, { "OpenSCManagerA", 3 },
	{ "OpenSCManagerW", 3 }, { "OpenServiceA", 3 }, { "OpenServiceW", 3 }, { "OpenThreadToken", 4 },
	{ "OpenTraceW", 255 }, { "PrivilegeCheck", 255 }, { "ProcessTrace", 255 }, { "QueryServiceConfig2W", 255 },
	{ "QueryServiceConfigA", 255 }, { "QueryServiceConfigW", 255 }, { "QueryServiceObjectSecurity", 255 },
	{ "QueryServiceStatus", 2 }, { "QueryServiceStatusEx", 255 }, { "ReadEventLogW", 255 },
	{ "RegCloseKey", 1 }, { "RegConnectRegistryA", 255 }, { "RegConnectRegistryW", 255 },
	{ "RegCopyTreeA", 255 }, { "RegCreateKeyA", 3 }, { "RegCreateKeyExA", 9 }, { "RegCreateKeyExW", 9 },
	{ "RegCreateKeyTransactedW", 255 }, { "RegCreateKeyW", 3 }, { "RegDeleteKeyA", 2 },
	{ "RegDeleteKeyExW", 255 }, { "RegDeleteKeyW", 2 }, { "RegDeleteTreeA", 255 }, { "RegDeleteTreeW", 255 },
	{ "RegDeleteValueA", 2 }, { "RegDeleteValueW", 2 }, { "RegEnumKeyA", 4 }, { "RegEnumKeyExA", 8 },
	{ "RegEnumKeyExW", 8 }, { "RegEnumKeyW", 255 }, { "RegEnumValueA", 8 }, { "RegEnumValueW", 8 },
	{ "RegFlushKey", 1 }, { "RegGetValueA", 7 }, { "RegGetValueW", 7 }, { "RegLoadKeyW", 255 },
	{ "RegNotifyChangeKeyValue", 255 }, { "RegOpenCurrentUser", 255 }, { "RegOpenKeyA", 3 },
	{ "RegOpenKeyExA", 5 }, { "RegOpenKeyExW", 5 }, { "RegOpenKeyTransactedW", 255 }, { "RegOpenKeyW", 3 },
	{ "RegQueryInfoKeyA", 12 }, { "RegQueryInfoKeyW", 12 }, { "RegQueryValueA", 4 }, { "RegQueryValueExA", 6 },
	{ "RegQueryValueExW", 6 }, { "RegQueryValueW", 255 }, { "RegReplaceKeyW", 255 }, { "RegRestoreKeyW", 255 },
	{ "RegSaveKeyExW", 255 }, { "RegSaveKeyW", 255 }, { "RegSetKeyValueW", 255 }, { "RegSetValueA", 5 },
	{ "RegSetValueExA", 6 }, { "RegSetValueExW", 6 }, { "RegSetValueW", 255 }, { "RegUnLoadKeyW", 255 },
	{ "RegisterEventSourceA", 2 }, { "RegisterEventSourceW", 255 }, { "RegisterServiceCtrlHandlerA", 255 },
	{ "RegisterServiceCtrlHandlerExA", 255 }, { "RegisterServiceCtrlHandlerExW", 255 },
	{ "RegisterServiceCtrlHandlerW", 255 }, { "RegisterTraceGuidsW", 255 }, { "ReportEventA", 9 },
	{ "ReportEventW", 9 }, { "RevertToSelf", 0 }, { "SetEntriesInAclA", 255 }, { "SetEntriesInAclW", 255 },
	{ "SetFileSecurityA", 3 }, { "SetFileSecurityW", 3 }, { "SetKernelObjectSecurity", 255 },
	{ "SetNamedSecurityInfoA", 255 }, { "SetNamedSecurityInfoW", 255 }, { "SetSecurityDescriptorDacl", 4 },
	{ "SetSecurityDescriptorGroup", 255 }, { "SetSecurityDescriptorOwner", 255 },
	{ "SetSecurityDescriptorSacl", 255 }, { "SetSecurityInfo", 255 }, { "SetServiceObjectSecurity", 255 },
	{ "SetServiceStatus", 255 }, { "SetThreadToken", 255 }, { "SetTokenInformation", 4 },
	{ "StartServiceA", 3 }, { "StartServiceCtrlDispatcherA", 255 }, { "StartServiceCtrlDispatcherW", 255 },
	{ "StartServiceW", 3 }, { "StartTraceW", 255 }, { "SystemFunction001", 255 }, { "SystemFunction005", 255 },
	{ "SystemFunction006", 255 }, { "SystemFunction007", 255 }, { "SystemFunction013", 255 },
	{ "SystemFunction024", 255 }, { "SystemFunction025", 255 }, { "SystemFunction027", 255 },
	{ "SystemFunction032", 255 }, { "SystemFunction036", 2 }, { "TraceEvent", 255 },
	{ "UnlockServiceDatabase", 255 }, { "UnregisterTraceGuids", 255 },
};

static const struct kgenome_emu_win_name names_shell32[] = {
	{ "CheckEscapesW", 255 }, { "CommandLineToArgvW", 2 }, { "DragAcceptFiles", 255 }, { "DragFinish", 255 },
	{ "DragQueryFile", 255 }, { "DragQueryFileA", 255 }, { "DragQueryFileW", 255 }, { "DragQueryPoint", 255 },
	{ "DuplicateIcon", 255 }, { "ExtractAssociatedIconA", 255 }, { "ExtractAssociatedIconW", 255 },
	{ "ExtractIconA", 255 }, { "ExtractIconEx", 255 }, { "ExtractIconExA", 255 }, { "ExtractIconExW", 255 },
	{ "ExtractIconW", 255 }, { "FindExecutableA", 255 }, { "FindExecutableW", 255 },
	{ "ILCreateFromPathW", 255 }, { "ILFree", 255 }, { "InitNetworkAddressControl", 255 },
	{ "PathMakeUniqueName", 255 }, { "SHAddToRecentDocs", 255 }, { "SHAppBarMessage", 255 },
	{ "SHBindToParent", 255 }, { "SHBrowseForFolderA", 255 }, { "SHBrowseForFolderW", 255 },
	{ "SHCLSIDFromString", 255 }, { "SHChangeNotify", 255 }, { "SHCreateDirectoryExA", 255 },
	{ "SHCreateDirectoryExW", 255 }, { "SHCreateItemFromIDList", 255 }, { "SHCreateItemFromParsingName", 255 },
	{ "SHCreateShellItem", 255 }, { "SHEmptyRecycleBinA", 255 }, { "SHEmptyRecycleBinW", 255 },
	{ "SHEvaluateSystemCommandTemplate", 255 }, { "SHFileOperationA", 255 }, { "SHFileOperationW", 255 },
	{ "SHGetDataFromIDListA", 255 }, { "SHGetDataFromIDListW", 255 }, { "SHGetDesktopFolder", 255 },
	{ "SHGetDiskFreeSpaceA", 255 }, { "SHGetDiskFreeSpaceExA", 255 }, { "SHGetDiskFreeSpaceExW", 255 },
	{ "SHGetFileInfoA", 255 }, { "SHGetFileInfoW", 255 }, { "SHGetFolderLocation", 255 },
	{ "SHGetFolderPathAndSubDirW", 255 }, { "SHGetFolderPathW", 5 }, { "SHGetIconOverlayIndexA", 255 },
	{ "SHGetInstanceExplorer", 255 }, { "SHGetKnownFolderItem", 255 }, { "SHGetKnownFolderPath", 255 },
	{ "SHGetMalloc", 255 }, { "SHGetPathFromIDListA", 2 }, { "SHGetPathFromIDListW", 2 },
	{ "SHGetSettings", 255 }, { "SHGetSpecialFolderLocation", 255 }, { "SHGetSpecialFolderPathA", 4 },
	{ "SHGetSpecialFolderPathW", 4 }, { "SHGetStockIconInfo", 255 }, { "SHInvokePrinterCommandA", 255 },
	{ "SHIsFileAvailableOffline", 255 }, { "SHLoadNonloadedIconOverlayIdentifiers", 255 },
	{ "SHOpenFolderAndSelectItems", 255 }, { "SHParseDisplayName", 255 }, { "SHPathPrepareForWriteA", 255 },
	{ "SHPathPrepareForWriteW", 255 }, { "SHQueryRecycleBinA", 255 }, { "SHQueryRecycleBinW", 255 },
	{ "SHQueryUserNotificationState", 255 }, { "SHSetLocalizedName", 255 },
	{ "SetCurrentProcessExplicitAppUserModelID", 255 }, { "ShellAboutA", 255 }, { "ShellAboutW", 255 },
	{ "ShellExecuteA", 6 }, { "ShellExecuteEx", 255 }, { "ShellExecuteExA", 1 }, { "ShellExecuteExW", 1 },
	{ "ShellExecuteW", 6 }, { "Shell_NotifyIconA", 255 }, { "Shell_NotifyIconW", 255 },
};

static const struct kgenome_emu_win_name names_shlwapi[] = {
	{ "AssocGetPerceivedType", 255 }, { "AssocQueryStringW", 255 }, { "ColorAdjustLuma", 255 },
	{ "ColorHLSToRGB", 255 }, { "ColorRGBToHLS", 255 }, { "PathAddBackslashW", 255 },
	{ "PathAddExtensionW", 255 }, { "PathAppendW", 2 }, { "PathCanonicalizeA", 2 }, { "PathCanonicalizeW", 2 },
	{ "PathCombineA", 3 }, { "PathCombineW", 3 }, { "PathCompactPathExW", 255 }, { "PathFileExistsA", 1 },
	{ "PathFileExistsW", 1 }, { "PathFindExtensionA", 1 }, { "PathFindExtensionW", 1 },
	{ "PathFindFileNameA", 1 }, { "PathFindFileNameW", 1 }, { "PathIsDirectoryA", 1 },
	{ "PathIsDirectoryW", 1 }, { "PathIsNetworkPathW", 255 }, { "PathIsRelativeW", 255 },
	{ "PathIsRootW", 255 }, { "PathIsUNCA", 255 }, { "PathIsUNCW", 255 }, { "PathIsURLW", 255 },
	{ "PathMakeSystemFolderW", 255 }, { "PathMatchSpecA", 255 }, { "PathMatchSpecW", 255 },
	{ "PathParseIconLocationW", 255 }, { "PathQuoteSpacesW", 255 }, { "PathRemoveArgsW", 255 },
	{ "PathRemoveBackslashW", 255 }, { "PathRemoveExtensionA", 255 }, { "PathRemoveExtensionW", 255 },
	{ "PathRemoveFileSpecA", 1 }, { "PathRemoveFileSpecW", 1 }, { "PathRenameExtensionW", 255 },
	{ "PathSkipRootW", 255 }, { "PathStripPathW", 255 }, { "PathStripToRootA", 255 },
	{ "PathStripToRootW", 255 }, { "PathUnquoteSpacesW", 255 }, { "SHAutoComplete", 255 },
	{ "SHCreateMemStream", 255 }, { "SHCreateStreamOnFileW", 255 }, { "SHDeleteKeyA", 255 },
	{ "SHDeleteKeyW", 255 }, { "SHDeleteValueA", 255 }, { "SHDeleteValueW", 255 }, { "SHSetValueA", 255 },
	{ "StrChrA", 2 }, { "StrCmpIW", 2 }, { "StrCmpLogicalW", 255 }, { "StrCmpNA", 255 }, { "StrCmpNIA", 255 },
	{ "StrCmpNIW", 255 }, { "StrCmpNW", 255 }, { "StrFormatByteSizeA", 3 }, { "StrFormatByteSizeW", 255 },
	{ "StrFormatKBSizeA", 255 }, { "StrFormatKBSizeW", 255 }, { "StrRChrA", 255 }, { "StrRChrIA", 255 },
	{ "StrRChrW", 255 }, { "StrStrA", 2 }, { "StrStrIA", 2 }, { "StrStrW", 2 }, { "StrToIntA", 1 },
	{ "StrTrimW", 255 }, { "UrlGetPartA", 255 }, { "UrlUnescapeA", 255 }, { "wnsprintfA", 255 },
	{ "wnsprintfW", 255 }, { "wvnsprintfA", 255 }, { "wvnsprintfW", 255 },
};

/* ws2_32's names beyond the socket calls win_api[] models: the resolver and the byte-order helpers (emu_win_net.c), in
 * strcmp order like every table here (the lookup is a binary search). A new library's table goes LAST in win_names[], so the trap numbers of every name before it do not move. */
static const struct kgenome_emu_win_name names_ws2[] = {
	{ "FreeAddrInfoW", 1 }, { "GetAddrInfoW", 4 }, { "freeaddrinfo", 1 }, { "getaddrinfo", 4 }, { "gethostbyname", 1 },
	{ "htonl", 1 }, { "htons", 1 }, { "inet_addr", 1 }, { "ntohl", 1 }, { "ntohs", 1 },
};

#define NAMES(a) a, (unsigned)(sizeof a / sizeof a[0])

static const struct {
	unsigned mod;
	const struct kgenome_emu_win_name *names;
	unsigned n;
} win_names[] = {
	{ KGENOME_EMU_WIN_MOD_K32,     NAMES(names_kernel32) },
	{ KGENOME_EMU_WIN_MOD_NTDLL,   NAMES(names_ntdll) },
	{ KGENOME_EMU_WIN_MOD_USER32,  NAMES(names_user32) },
	{ KGENOME_EMU_WIN_MOD_ADVAPI32, NAMES(names_advapi32) },
	{ KGENOME_EMU_WIN_MOD_SHELL32, NAMES(names_shell32) },
	{ KGENOME_EMU_WIN_MOD_SHLWAPI, NAMES(names_shlwapi) },
	{ KGENOME_EMU_WIN_MOD_WS2,     NAMES(names_ws2) },
};

/* The names of one library (kernelbase has kernel32's), and the number of the first of them in the whole
 * table, which is what a stub's trap number is made from. Zero names for a library with none. */
unsigned kgenome_emu_win_export_names(unsigned mod, const struct kgenome_emu_win_name **names, unsigned *first)
{
	unsigned i, base = 0;

	if (mod == KGENOME_EMU_WIN_MOD_KBASE)
		mod = KGENOME_EMU_WIN_MOD_K32;
	for (i = 0; i < sizeof win_names / sizeof win_names[0]; i++) {
		if (win_names[i].mod == mod) {
			*names = win_names[i].names;
			*first = base;
			return win_names[i].n;
		}
		base += win_names[i].n;
	}
	*names = NULL;
	*first = 0;
	return 0;
}

const struct kgenome_emu_win_name *kgenome_emu_win_export_at(unsigned flat, unsigned *mod)
{
	unsigned i;

	for (i = 0; i < sizeof win_names / sizeof win_names[0]; i++) {
		if (flat < win_names[i].n) {
			if (mod)
				*mod = win_names[i].mod;
			return &win_names[i].names[flat];
		}
		flat -= win_names[i].n;
	}
	return NULL;
}

uint32_t kgenome_emu_win_export_trap(unsigned flat)
{
	return KGENOME_EMU_WIN_API_BASE + KGENOME_EMU_WIN_API_COUNT + flat;
}

unsigned kgenome_emu_win_export_argc(unsigned flat)
{
	const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(flat, NULL);

	return w ? w->argc : 0u;
}

/*
 * WHAT A NAME WITHOUT A MODEL ANSWERS: 0, except the registry. A Reg* call answers a Win32 error code, and 0
 * is ERROR_SUCCESS - "the key is open, the handle is where you asked" - with nothing written there, which is a
 * lie a guest follows into a read through a handle that does not exist (measured, a Themida loader's probes of
 * HKLM). An environment with an empty registry says ERROR_FILE_NOT_FOUND (2). Closing and flushing a key
 * that was never opened is not an error here.
 */
/*
 * A LISTED EXPORT WITH NO MODEL OF ITS OWN THAT STILL HAS AN ANSWER (THM-6). Every such name answered 0 and
 * wrote nothing (kgenome_emu_win_export_answer), which is a wrong answer for two kinds:
 *
 *   - a Zw* name is the same function as its Nt* name in ntdll, so it is answered by the Nt* model
 *     (ZwQueryInformationProcess was "success" over whatever the buffer held, for every class);
 *   - a call that answers through an out-parameter writes it, with what a process with no debugger
 *     and no WOW64 layer is told: CheckRemoteDebuggerPresent (FALSE, success), IsWow64Process (FALSE,
 *     success: this machine is native, as ProcessWow64Information says), GetThreadContext (the debug
 *     registers zero, success - CONTEXT.Dr0..Dr3, Dr6, Dr7 at 0x48..0x70 on amd64, 0x04..0x18 on i386).
 *     They returned FALSE - "the call failed" - with the caller's buffer as it was.
 *
 * Sets *mine to 0 for a name that is not one of these; the caller then answers it as unmodelled.
 */
uint64_t kgenome_emu_win_export_do(struct kgenome_emu *e, unsigned flat, int *stop_out, int *mine)
{
	const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(flat, NULL);
	const unsigned ptr = e->bits == 32 ? 4u : 8u;
	uint64_t v = 0, p;
	unsigned i;

	*mine = 0;
	*stop_out = 0;
	if (!w || !w->name)
		return 0;
	/* the machine's own answers: the module list, the process list, the directory, a file, the token (THM6), the Zw
	 * twin of a name answered here included */
	v = kgenome_emu_win_query_do(e, w->name, mine);
	if (*mine)
		return v;
	v = kgenome_emu_win_crt_do(e, w->name, mine);
	if (*mine)
		return v;
	v = kgenome_emu_win_proc_do(e, w->name, stop_out, mine);
	if (*mine)
		return v;
	v = kgenome_emu_win_net_do(e, w->name, mine);
	if (*mine)
		return v;
	if (w->name[0] == 'Z' && w->name[1] == 'w') {
		for (i = 0; i < KGENOME_EMU_WIN_API_COUNT; i++) {
			const char *nm = kgenome_emu_win_api_name(i);

			if (nm && nm[0] == 'N' && nm[1] == 't' && !strcmp(nm + 2, w->name + 2)) {
				*mine = 1;
				return kgenome_emu_winapi_do(e, i, stop_out);
			}
		}
		return 0;
	}
	if (!strcmp(w->name, "RtlInitializeCriticalSection") || !strcmp(w->name, "InitializeCriticalSectionEx")) {
		*mine = 1;
		kgenome_emu_win_cs_init(e);
		return w->name[0] == 'R' ? 0u : 1u;     /* STATUS_SUCCESS; TRUE */
	}
	/* A copy inside the guest's own process: RtlMoveMemory(dst, src, len) (void), WriteProcessMemory(process, dst, src, len, &written) (TRUE once
	 * the whole length is copied; a handle is the one process there is). */
	if (!strcmp(w->name, "RtlMoveMemory") || !strcmp(w->name, "WriteProcessMemory")) {
		const unsigned k = w->name[0] == 'R' ? 0u : 1u;
		const uint64_t n = kgenome_emu_win_arg(e, k + 2u), got = kgenome_emu_mem_copy(e, kgenome_emu_win_arg(e, k), kgenome_emu_win_arg(e, k + 1u), n);

		*mine = 1;
		p = k ? kgenome_emu_win_arg(e, 4) : 0;
		if (p)
			kgenome_emu_mem_wr(e, p, &got, ptr);
		return k ? (got == n) : 0u;
	}
	if (!strcmp(w->name, "CheckRemoteDebuggerPresent") || !strcmp(w->name, "IsWow64Process")) {
		*mine = 1;
		p = kgenome_emu_win_arg(e, 1);
		return p && kgenome_emu_mem_wr(e, p, &v, 4u) ? 1u : 0u;
	}
	if (!strcmp(w->name, "GetThreadContext")) {
		static const unsigned dr64[6] = { 0x48u, 0x50u, 0x58u, 0x60u, 0x68u, 0x70u };
		static const unsigned dr32[6] = { 0x04u, 0x08u, 0x0cu, 0x10u, 0x14u, 0x18u };
		const unsigned *dr = ptr == 8u ? dr64 : dr32;

		*mine = 1;
		p = kgenome_emu_win_arg(e, 1);
		if (!p)
			return 0;
		for (i = 0; i < 6u; i++)
			if (!kgenome_emu_mem_wr(e, p + dr[i], &v, ptr))
				return 0;
		return 1;
	}
	return 0;
}

/* A Zw* alias, and the calls that answer through an out-parameter, are answered before this, by
 * kgenome_emu_win_export_do (emu_winapi.c, THM-6). */
uint64_t kgenome_emu_win_export_answer(unsigned flat)
{
	unsigned mod = 0;
	const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(flat, &mod);

	if (w && mod == KGENOME_EMU_WIN_MOD_ADVAPI32 && !strncmp(w->name, "Reg", 3u) &&
	    strcmp(w->name, "RegCloseKey") && strcmp(w->name, "RegFlushKey"))
		return 2u;
	return 0;
}

unsigned kgenome_emu_win_export_total(void)
{
	unsigned i, n = 0;

	for (i = 0; i < sizeof win_names / sizeof win_names[0]; i++)
		n += win_names[i].n;
	return n;
}

/*
 * THE ARGUMENT COUNT OF A NAMED API, from the two tables this environment already keeps - the modelled ones
 * (win_api[], emu_win.c) and the listed exports above - for a reader that wants to know how many words an i386
 * stdcall callee pops without running anything (the lineage stages, diag_lineage_state.c). One table,
 * so what the emulator pops and what the analysis assumes cannot disagree. KGENOME_EMU_WIN_ARGC_UNKNOWN when
 * the name is in neither or nobody knows its count.
 */
unsigned kgenome_emu_win_argc_of_name(const char *name)
{
	unsigned i, n;

	if (!name)
		return KGENOME_EMU_WIN_ARGC_UNKNOWN;
	for (i = 0, n = kgenome_emu_win_api_count(); i < n; i++)
		if (!strcmp(kgenome_emu_win_api_name(i), name))
			return kgenome_emu_win_api_argc(i);
	for (i = 0, n = kgenome_emu_win_export_total(); i < n; i++) {
		const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(i, NULL);

		if (w && !strcmp(w->name, name))
			return w->argc;
	}
	return KGENOME_EMU_WIN_ARGC_UNKNOWN;
}

/*
 * A `syscall` a Windows guest issues itself: its number is not one of the trap ids the library stubs load (those are in
 * [KGENOME_EMU_WIN_API_BASE, + the modelled and export-only names)), so it is an NT service number and nothing here serves it.
 */
int kgenome_emu_win_direct_syscall(struct kgenome_emu *e)
{
	unsigned wid;

	return e->win_k32_base && !kgenome_emu_obs_win_id(e, &wid);    /* the one range test of a trap id (emu_obs.c) */
}
