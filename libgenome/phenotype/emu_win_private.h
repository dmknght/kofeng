/*
 * emu_win_private.h - what the emulator's WINDOWS ENVIRONMENT shares between its files. NOT PART OF
 * THE SURFACE.
 *
 * The environment a PE guest calls into: the modelled API ids (one table, emu_win_names.c, and the
 * dispatch, emu_winapi.c), the modules and the miss thunks (emu_win.c), the heap and the exception
 * dispatcher (emu_win_exc.c). It is part of the emulator's core, not of an architecture's entry: the
 * Linux environment's syscall path (emu_sys.c) hands it the API traps, and the run loop
 * (emu_run_private.h) asks it whether a fault is a guest's to handle. Private to libgenome/phenotype/.
 */
#ifndef KGENOME_EMU_WIN_PRIVATE_H
#define KGENOME_EMU_WIN_PRIVATE_H

#include "emu_private.h"

/* ---- the Windows API ids, shared by the table and the dispatch ---- */

#define KGENOME_EMU_WIN_API_BASE   0x57494e00u      /* 'W','I','N',0 */

enum {
	KGENOME_EMU_WIN_GetModuleHandleA = 0,
	KGENOME_EMU_WIN_GetModuleHandleW,
	KGENOME_EMU_WIN_GetProcAddress,
	KGENOME_EMU_WIN_LoadLibraryA,
	KGENOME_EMU_WIN_LoadLibraryW,
	KGENOME_EMU_WIN_VirtualAlloc,
	KGENOME_EMU_WIN_VirtualFree,
	KGENOME_EMU_WIN_VirtualProtect,
	KGENOME_EMU_WIN_ExitProcess,
	KGENOME_EMU_WIN_GetCurrentProcess,
	KGENOME_EMU_WIN_IsDebuggerPresent,
	KGENOME_EMU_WIN_GetLastError,
	KGENOME_EMU_WIN_SetLastError,
	KGENOME_EMU_WIN_GetVersion,
	KGENOME_EMU_WIN_GetCurrentProcessId,
	KGENOME_EMU_WIN_GetTickCount,
	KGENOME_EMU_WIN_AddVectoredExceptionHandler,
	KGENOME_EMU_WIN_RemoveVectoredExceptionHandler,
	KGENOME_EMU_WIN_GetProcessHeap,
	KGENOME_EMU_WIN_HeapAlloc,
	KGENOME_EMU_WIN_HeapFree,
	KGENOME_EMU_WIN_HeapReAlloc,
	KGENOME_EMU_WIN_HeapSize,
	KGENOME_EMU_WIN_VirtualQuery,
	KGENOME_EMU_WIN_GetSystemInfo,
	KGENOME_EMU_WIN_Sleep,
	KGENOME_EMU_WIN_QueryPerformanceCounter,
	KGENOME_EMU_WIN_QueryPerformanceFrequency,
	KGENOME_EMU_WIN_GetSystemTimeAsFileTime,
	KGENOME_EMU_WIN_GetCurrentThreadId,
	KGENOME_EMU_WIN_GetCurrentThread,
	KGENOME_EMU_WIN_TlsAlloc,
	KGENOME_EMU_WIN_TlsGetValue,
	KGENOME_EMU_WIN_TlsSetValue,
	KGENOME_EMU_WIN_TlsFree,
	KGENOME_EMU_WIN_InitializeCriticalSection,
	KGENOME_EMU_WIN_EnterCriticalSection,
	KGENOME_EMU_WIN_LeaveCriticalSection,
	KGENOME_EMU_WIN_DeleteCriticalSection,
	KGENOME_EMU_WIN_FlushInstructionCache,
	KGENOME_EMU_WIN_GetStdHandle,
	KGENOME_EMU_WIN_CloseHandle,
	KGENOME_EMU_WIN_SetUnhandledExceptionFilter,
	KGENOME_EMU_WIN_GetModuleFileNameA,
	KGENOME_EMU_WIN_GetModuleFileNameW,
	KGENOME_EMU_WIN_GetCommandLineA,
	KGENOME_EMU_WIN_GetCommandLineW,
	KGENOME_EMU_WIN_lstrlenA,
	KGENOME_EMU_WIN_RtlAddFunctionTable,
	KGENOME_EMU_WIN_RtlAllocateHeap,
	KGENOME_EMU_WIN_RtlFreeHeap,
	KGENOME_EMU_WIN_NtQueryInformationProcess,
	KGENOME_EMU_WIN_FreeLibrary,
	KGENOME_EMU_WIN_LocalAlloc,
	KGENOME_EMU_WIN_LocalFree,
	KGENOME_EMU_WIN_GlobalAlloc,
	KGENOME_EMU_WIN_GlobalFree,
	KGENOME_EMU_WIN_lstrcmpA,
	KGENOME_EMU_WIN_lstrcmpiA,
	KGENOME_EMU_WIN_lstrcpyA,
	KGENOME_EMU_WIN_lstrcatA,
	KGENOME_EMU_WIN_lstrlenW,
	KGENOME_EMU_WIN_MultiByteToWideChar,
	KGENOME_EMU_WIN_WideCharToMultiByte,
	KGENOME_EMU_WIN_OutputDebugStringA,
	KGENOME_EMU_WIN_SetErrorMode,
	KGENOME_EMU_WIN_GetStartupInfoA,
	KGENOME_EMU_WIN_GetStartupInfoW,
	KGENOME_EMU_WIN_GetSystemDirectoryA,
	KGENOME_EMU_WIN_GetWindowsDirectoryA,
	KGENOME_EMU_WIN_GetTempPathA,
	KGENOME_EMU_WIN_GetFileAttributesA,
	KGENOME_EMU_WIN_CreateFileA,
	KGENOME_EMU_WIN_ReadFile,
	KGENOME_EMU_WIN_WriteFile,
	KGENOME_EMU_WIN_SetFilePointer,
	KGENOME_EMU_WIN_GetFileSize,
	KGENOME_EMU_WIN_CreateThread,
	KGENOME_EMU_WIN_ResumeThread,
	KGENOME_EMU_WIN_WaitForSingleObject,
	KGENOME_EMU_WIN_TerminateProcess,
	KGENOME_EMU_WIN_RaiseException,
	KGENOME_EMU_WIN_UnhandledExceptionFilter,
	KGENOME_EMU_WIN_InterlockedIncrement,
	KGENOME_EMU_WIN_InterlockedDecrement,
	KGENOME_EMU_WIN_NtProtectVirtualMemory,
	KGENOME_EMU_WIN_NtAllocateVirtualMemory,
	KGENOME_EMU_WIN_RtlGetVersion,
	KGENOME_EMU_WIN_RtlDecompressBuffer,
	KGENOME_EMU_WIN_LdrLoadDll,
	KGENOME_EMU_WIN_LdrGetProcedureAddress,
	KGENOME_EMU_WIN_InitializeCriticalSectionAndSpinCount,
	KGENOME_EMU_WIN_IsProcessorFeaturePresent,
	KGENOME_EMU_WIN_IsValidCodePage,
	KGENOME_EMU_WIN_IsBadReadPtr,
	KGENOME_EMU_WIN_IsBadWritePtr,
	KGENOME_EMU_WIN_InterlockedExchange,
	KGENOME_EMU_WIN_InterlockedCompareExchange,
	KGENOME_EMU_WIN_SetHandleCount,
	KGENOME_EMU_WIN_SetStdHandle,
	KGENOME_EMU_WIN_SetEnvironmentVariableA,
	KGENOME_EMU_WIN_SetEnvironmentVariableW,
	KGENOME_EMU_WIN_SetConsoleCtrlHandler,
	KGENOME_EMU_WIN_FreeEnvironmentStringsA,
	KGENOME_EMU_WIN_FreeEnvironmentStringsW,
	KGENOME_EMU_WIN_FlushFileBuffers,
	KGENOME_EMU_WIN_FindClose,
	KGENOME_EMU_WIN_DecodePointer,
	KGENOME_EMU_WIN_EncodePointer,
	KGENOME_EMU_WIN_DeleteFileA,
	KGENOME_EMU_WIN_DisableThreadLibraryCalls,
	KGENOME_EMU_WIN_HeapCreate,
	KGENOME_EMU_WIN_HeapDestroy,
	KGENOME_EMU_WIN_GetCPInfo,
	KGENOME_EMU_WIN_GetACP,
	KGENOME_EMU_WIN_GetOEMCP,
	KGENOME_EMU_WIN_IsUserAnAdmin,
	KGENOME_EMU_WIN_SHGetFolderPathA,
	KGENOME_EMU_WIN_CoInitialize,
	KGENOME_EMU_WIN_CoUninitialize,
	/* ws2_32. The environment is a SCRIPTED PEER - see winapi_do. */
	KGENOME_EMU_WIN_WSAStartup,
	KGENOME_EMU_WIN_WSACleanup,
	KGENOME_EMU_WIN_WSASocketA,
	KGENOME_EMU_WIN_WSASocketW,
	KGENOME_EMU_WIN_socket,
	KGENOME_EMU_WIN_connect,
	KGENOME_EMU_WIN_recv,
	KGENOME_EMU_WIN_send,
	KGENOME_EMU_WIN_sendto,
	KGENOME_EMU_WIN_recvfrom,
	KGENOME_EMU_WIN_closesocket,
	KGENOME_EMU_WIN_bind,
	KGENOME_EMU_WIN_listen,
	KGENOME_EMU_WIN_accept,
	KGENOME_EMU_WIN_shutdown,
	KGENOME_EMU_WIN_setsockopt,
	KGENOME_EMU_WIN_ioctlsocket,
	/* mscoree: the runtime's two entry points - see KGENOME_EMU_WIN_MOD_MSCOREE. */
	KGENOME_EMU_WIN_RtlAddVectoredExceptionHandler,
	KGENOME_EMU_WIN_RtlRemoveVectoredExceptionHandler,

	KGENOME_EMU_WIN_CorExeMain,
	KGENOME_EMU_WIN_CorDllMain,
	/* audit_emucrash 2026-12-18: as export-only stubs answering 0 these left the caller's buffer or pointer unset. */
	KGENOME_EMU_WIN_GetEnvironmentStringsA,
	KGENOME_EMU_WIN_GetEnvironmentStringsW,
	KGENOME_EMU_WIN_wsprintfA,
	KGENOME_EMU_WIN_wsprintfW,
	KGENOME_EMU_WIN_wvsprintfA,
	KGENOME_EMU_WIN_wvsprintfW,

	/*
	 * THE COUNT COMES FROM THE ENUM AND THE ENUM IS CHECKED AGAINST THE
	 * TABLE, because writing it by hand is how this broke.
	 *
	 * KGENOME_EMU_WIN_API_COUNT was a literal, the table grew by 34 entries and the
	 * literal was set to 53 for 52 of them, and the one-past read crashed
	 * the scanner in win_eq_nocase against a name pointer that was never
	 * written. The header already says of the table that "a table in each
	 * place is a table that disagrees after the first edit"; a hand
	 * written length is the same mistake one step smaller.
	 */
	KGENOME_EMU_WIN_API__LAST
};

#define KGENOME_EMU_WIN_API_COUNT ((unsigned)KGENOME_EMU_WIN_API__LAST)

/* The process and thread ids the environment's process has (GetCurrentProcessId, GetCurrentThreadId). */
#define KGENOME_EMU_WIN_PID 0x1000u
#define KGENOME_EMU_WIN_TID 0x2000u
/* ...and its parent's, explorer.exe (ProcessBasicInformation, the process list of emu_win_query.c) */
#define KGENOME_EMU_WIN_PARENT_PID 0x400u
/* What the environment hands out for a process it does not run (emu_win_proc.c, emu_win_query.c): one handle for any
 * process opened or started, its first thread's, and the ids of a process CreateProcess "started". */
#define KGENOME_EMU_WIN_H_PROCESS   0x7f0u
#define KGENOME_EMU_WIN_H_THREAD    0x7f4u
#define KGENOME_EMU_WIN_CHILD_PID   0x1100u
#define KGENOME_EMU_WIN_CHILD_TID   0x2100u

/* The questions about the machine a listed export without a model of its own still answers (emu_win_query.c);
 * *mine 0 for a name that is not one of them. */
uint64_t kgenome_emu_win_query_do(struct kgenome_emu *e, const char *name, int *mine);
/* GetFileAttributes: the attributes of the file argument 0 names, INVALID_FILE_ATTRIBUTES when the machine has none */
uint64_t kgenome_emu_win_file_attr(struct kgenome_emu *e, int wide);
/* An initialised CRITICAL_SECTION at argument 0: LockCount -1, the rest 0 (emu_winapi.c) */
void kgenome_emu_win_cs_init(struct kgenome_emu *e);
uint64_t kgenome_emu_win_miss_thunk(struct kgenome_emu *e);
uint64_t kgenome_emu_win_fake_lib(struct kgenome_emu *e, const char *name);
uint64_t kgenome_emu_win_fake_find(const struct kgenome_emu *e, const char *name);
#define KGENOME_EMU_HBLK_FREED (~(uint64_t)0)
int kgenome_emu_win_heap_note(struct kgenome_emu *e, uint64_t va, uint64_t size);
/* HeapAlloc's block, from the process heap's region or fresh pages (emu_win.c, kgenome_emu_win_heap_make) */
uint64_t kgenome_emu_win_heap_alloc(struct kgenome_emu *e, uint64_t sz);
/* The first block of the heap's region starts past the _HEAP structure (0x5a0 bytes on i386, 0x740 on amd64 in the
 * build the machine reports), on its granule `g` (8 / 16). */
#define KGENOME_EMU_WIN_HEAP_FIRST(g) ((g) == 16u ? 0x800u : 0x600u)
struct kgenome_emu_hblk *kgenome_emu_win_heap_find(const struct kgenome_emu *e, uint64_t va);
int kgenome_emu_win_is_fake(const struct kgenome_emu *e, uint64_t h);
uint64_t kgenome_emu_win_mod_of(struct kgenome_emu *e, const char *name);
uint64_t kgenome_emu_win_mod_load(struct kgenome_emu *e, const char *name);

uint64_t kgenome_emu_win_arg(struct kgenome_emu *e, unsigned i);
int kgenome_emu_lay_decomp(struct kgenome_emu *e, struct kgenome_emu_decomp_req *rq);
int kgenome_emu_win_direct_syscall(struct kgenome_emu *e);          /* emu_win_names.c */
uint64_t kgenome_emu_win_rtl_decompress(struct kgenome_emu *e);   /* emu_win_decomp.c */
void kgenome_emu_win_str(struct kgenome_emu *e, uint64_t va, char *out, unsigned cap,
		int wide);
uint64_t kgenome_emu_win_alloc(struct kgenome_emu *e, uint64_t want, unsigned prot);
uint64_t kgenome_emu_win_alloc32(struct kgenome_emu *e, uint64_t want, unsigned prot);
unsigned kgenome_emu_win_prot(uint64_t p);
uint64_t kgenome_emu_win_ret_magic(const struct kgenome_emu *e);
int kgenome_emu_win_exc_begin(struct kgenome_emu *e);
int kgenome_emu_win_exc_armed(struct kgenome_emu *e);
int kgenome_emu_exc_repeats(struct kgenome_emu *e);   /* the same fault in the same machine state, WIN_EXC_REPEAT_MAX times running */
int kgenome_emu_win_exc_return(struct kgenome_emu *e);
void kgenome_emu_win_trace(struct kgenome_emu *e, const char *api, const char *arg,
		uint64_t ret);
void kgenome_emu_win_event_note(struct kgenome_emu *e, unsigned api, uint64_t ret);
uint64_t kgenome_emu_win_sock_new(struct kgenome_emu *e);
int kgenome_emu_win_sock_first_read(struct kgenome_emu *e, uint64_t s);
uint64_t kgenome_emu_winapi_do(struct kgenome_emu *e, unsigned id, int *stop_out);
uint64_t kgenome_emu_win_export_do(struct kgenome_emu *e, unsigned flat, int *stop_out, int *mine);
/* VirtualAlloc's model in the guest's own process: VirtualAlloc and VirtualAllocEx (emu_winapi.c) */
uint64_t kgenome_emu_win_valloc(struct kgenome_emu *e, uint64_t at, uint64_t sz, uint64_t type, uint64_t pr);
/* The CRT names that do work (emu_win_crt.c) and the process, thread and object names (emu_win_proc.c); *mine 0 for another name. */
uint64_t kgenome_emu_win_crt_do(struct kgenome_emu *e, const char *name, int *mine);
uint64_t kgenome_emu_win_proc_do(struct kgenome_emu *e, const char *name, int *stop_out, int *mine);
/* ws2_32's resolver and byte-order helpers (emu_win_net.c); and the name the resolver answered an address for (198.18.0.0/15,
 * network order), NULL when the address is not one of its answers. */
#define KGENOME_EMU_WIN_DNS_MAX  256u   /* names a run resolves; the next is "host not found" (said by the call's string) */
#define KGENOME_EMU_WIN_DNS_NAME 256u   /* bytes of a name, the NUL included (a DNS name is at most 253) */
uint64_t kgenome_emu_win_net_do(struct kgenome_emu *e, const char *name, int *mine);
/* The same answers for any caller (a Linux import too: emu_lin_libc_model.c): the name, its first four arguments read by the
 * caller's convention, and whether glibc's layouts and errors apply (lin 1) or ws2_32's (0). */
struct kgenome_emu_net_req { const char *name; uint64_t a[4]; uint8_t lin; };
uint64_t kgenome_emu_net_do(struct kgenome_emu *e, const struct kgenome_emu_net_req *q, int *mine);
const char *kgenome_emu_win_dns_name(const struct kgenome_emu *e, const uint8_t a[4]);

#endif /* KGENOME_EMU_WIN_PRIVATE_H */
