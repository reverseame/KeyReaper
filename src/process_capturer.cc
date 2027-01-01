#include <stdio.h>
#include <windows.h>
#include <psapi.h>
#include <fstream>
#include <tlhelp32.h>
#include <algorithm>
#pragma comment(lib, "Kernel32.lib")

#include "key_scanner.h"
#include "process_capturer.h"
#include <ntdll.h>
#include <TitanEngine.h>
#include <winntheap.h>
#include "config.h"
#include "injection/injector.h"
#include "injection/custom_ipc.h"
using ProgramResult = error_handling::ProgramResult;
using ErrorResult = error_handling::ErrorResult;
using OkResult = error_handling::OkResult;
using Key = key_scanner::Key;

#include <vector>
#include <algorithm>
#include <set>
#include <map>
using namespace std;

#include <iostream>
SIZE_T show_module(MEMORY_BASIC_INFORMATION info) {
    SIZE_T usage = 0;

    printf(" Allocation base: 0x%p\n", (void*) info.AllocationBase);
    printf(" Region size: 0x%zx\n", info.RegionSize);
    printf(" Last region address: 0x%p\n", (void*)(info.RegionSize + (ULONG_PTR) info.AllocationBase));


    std::cout << " [i] " << info.BaseAddress << "(" << info.RegionSize / 1024 << ")\t";
    switch (info.State) {
    case MEM_COMMIT:
        std::cout << "Committed";
        break;
    case MEM_RESERVE:
        std::cout << "Reserved";
        break;
    case MEM_FREE:
        std::cout << "Free";
        break;
    }
    std::cout << "\t";
    switch (info.Type) {
    case MEM_IMAGE:
        std::cout << "Code Module";
        break;
    case MEM_MAPPED:
        std::cout << "Mapped     ";
        break;
    case MEM_PRIVATE:
        std::cout << "Private    ";
    }
    std::cout << "\t";

    int guard = 0, nocache = 0;

    if ( info.AllocationProtect & PAGE_NOCACHE)
        nocache = 1;
    if ( info.AllocationProtect & PAGE_GUARD )
        guard = 1;

    info.AllocationProtect &= ~(PAGE_GUARD | PAGE_NOCACHE);

    if ((info.State == MEM_COMMIT) && (info.AllocationProtect == PAGE_READWRITE || info.AllocationProtect == PAGE_READONLY))
        usage += info.RegionSize;

    switch (info.AllocationProtect) {
    case PAGE_READONLY:
        std::cout << "Read Only";
        break;
    case PAGE_READWRITE:
        std::cout << "Read/Write";
        break;
    case PAGE_WRITECOPY:
        std::cout << "Copy on Write";
        break;
    case PAGE_EXECUTE:
        std::cout << "Execute only";
        break;
    case PAGE_EXECUTE_READ:
        std::cout << "Execute/Read";
        break;
    case PAGE_EXECUTE_READWRITE:
        std::cout << "Execute/Read/Write";
        break;
    case PAGE_EXECUTE_WRITECOPY:
        std::cout << "COW Executable";
        break;
    }

    if (guard)
        std::cout << "\tguard page";
    if (nocache)
        std::cout << "\tnon-cacheable";
    std::cout << "\n\n";
    return usage;
}

namespace process_manipulation {

#define PAGE_SIZE 0x1000
#define PAGE_ALIGN(Va)          ((ULONG_PTR)((ULONG_PTR)(Va) & ~(PAGE_SIZE - 1)))
static bool IgnoreThisRead(HANDLE hProcess, LPVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead) {
  typedef BOOL(WINAPI * QUERYWORKINGSETEX)(HANDLE, PVOID, DWORD);
  static auto fnQueryWorkingSetEx = QUERYWORKINGSETEX(GetProcAddress(GetModuleHandleW(L"psapi.dll"), "QueryWorkingSetEx"));
  if(!fnQueryWorkingSetEx)
    return false;
  PSAPI_WORKING_SET_EX_INFORMATION wsi;
  wsi.VirtualAddress = (PVOID) PAGE_ALIGN(lpBaseAddress);
  if(fnQueryWorkingSetEx(hProcess, &wsi, sizeof(wsi)) && !wsi.VirtualAttributes.Valid) {
    MEMORY_BASIC_INFORMATION mbi;
    if(VirtualQueryEx(hProcess, wsi.VirtualAddress, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT/* && mbi.Type == MEM_PRIVATE*/) {
      memset(lpBuffer, 0, nSize);
      if(lpNumberOfBytesRead)
        *lpNumberOfBytesRead = nSize;
      return true;
    }
  }
  return false;
}

bool MemoryReadSafePage(HANDLE hProcess, LPVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead) {
  if(IgnoreThisRead(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead))
    return true;
  return MemoryReadSafe(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead);
}

bool MemIsCanonicalAddress(UINT_PTR Address) {
#ifndef _WIN64
    // 32-bit mode only supports 4GB max, so limits are
    // not an issue
    return true;
#else
    // The most-significant 16 bits must be all 1 or all 0.
    // (64 - 16) = 48bit linear address range.
    //
    // 0xFFFF800000000000 = Significant 16 bits set
    // 0x0000800000000000 = 48th bit set
    return (((Address & 0xFFFF800000000000) + 0x800000000000) & ~0x800000000000) == 0;
#endif //_WIN64
}

bool MemReadDumb(HANDLE proc_handle, UINT_PTR BaseAddress, void* Buffer, SIZE_T Size) {
  if(!MemIsCanonicalAddress(BaseAddress) || !Buffer || !Size)
    return false;

  SIZE_T offset = 0;
  SIZE_T requestedSize = Size;
  SIZE_T sizeLeftInFirstPage = PAGE_SIZE - (BaseAddress & (PAGE_SIZE - 1));
  SIZE_T readSize = min(sizeLeftInFirstPage, requestedSize);

  bool success = true;
  while(readSize) {
    SIZE_T bytesRead = 0;
    if(!MemoryReadSafePage(proc_handle, (PVOID)(BaseAddress + offset), (PBYTE)Buffer + offset, readSize, &bytesRead))
      success = false;
    offset += readSize;
    requestedSize -= readSize;
    readSize = min((SIZE_T)PAGE_SIZE, requestedSize);
  }
  return success;
}

ULONG_PTR GetRegionStart(HANDLE process, ULONG_PTR valid_address_in_region) {
  MEMORY_BASIC_INFORMATION mbi;
  if (VirtualQueryEx(process, (LPCVOID) valid_address_in_region, &mbi, sizeof(mbi))) {
    return  (ULONG_PTR) mbi.BaseAddress;
  }
  return 0;
}

SIZE_T GetRegionSize(HANDLE hProcess, ULONG_PTR heapBase) {
  SIZE_T totalSize = 0;
  MEMORY_BASIC_INFORMATION mbi;
  LPVOID currentAddress = reinterpret_cast<LPVOID>(heapBase);

  while (VirtualQueryEx(hProcess, currentAddress, &mbi, sizeof(mbi))) {
    // Stop if we hit an uncommitted region
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE)
      break;

    totalSize += mbi.RegionSize;
    currentAddress = (LPVOID)((uintptr_t)mbi.BaseAddress + mbi.RegionSize);
  }

  return totalSize;
}

nt_suspend::pNtSuspendProcess ProcessCapturer::fNtPauseProcess = nullptr; // static class member
nt_suspend::pNtResumeProcess ProcessCapturer::fNtResumeProcess = nullptr; // static class member

SIZE_T HeapSegment::GetSize() const {
  return size_;
}

ULONG_PTR HeapSegment::GetBaseAddress() const {
  return base_address_;
}

ULONG_PTR HeapSegment::GetLastAddress() const {
  return base_address_ + size_;
}

bool HeapSegment::IsAddressInHeap(ULONG_PTR pointer) const {
  return pointer <= GetLastAddress() && pointer >= GetBaseAddress();
};

bool HeapSegment::RebaseAddress(ULONG_PTR* pointer, ULONG_PTR new_base_address) const {
  if (!IsAddressInHeap(*pointer)) {
    
    // printf(" > Pointer: %p\n", (void*) *pointer);
    // printf(" > Final:   %p\n", (void*) GetLastAddress());
    // printf(" > Base:    %p\n", (void*) GetBaseAddress());
    
    return false;
  
  } else {
    *pointer -= GetBaseAddress();
    *pointer += new_base_address;
    return true;
  }
}

// Rights of the handle kept for the whole scan: memory map, PEB and memory reads. Pausing, killing and
// injecting open their own handles with the rights they need.
constexpr DWORD kCaptureAccess = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;

ProcessCapturer::ProcessCapturer(unsigned int pid) 
    : pid_(pid), suspended_(false), is_privileged_(false), is_controller_dll_injected_(false), 
    injection_failed_(false), is_mailslot_server_started_(false), mailslot_thread_handle_(NULL),
    is_controller_server_running_(false), injection_client_(pid), proc_handle_(NULL) {

  // SeDebugPrivilege first: with it enabled, OpenProcess does not check the target's DACL, so a target that
  // denies access to its own process object (self-protecting malware) can still be opened.
  ProgramResult pr = ObtainSeDebug();
  if (pr.IsOk()) printf(" [i] Running privileged (SE_DEBUG token)\n");
  else printf(" [i] Running without privileges (could not obtain SE_DEBUG token)\n");

  if (!IsProcessAlive()) return;
  
  HANDLE proc = OpenProcess(kCaptureAccess, FALSE, pid);
  if (proc == NULL) {
    printf("[x] Could not open general handle to process\n");
    exit(1);
  
  } else proc_handle_ = proc;

  // DYNAMIC FUNCTIONS
  HMODULE hNtDll = GetModuleHandleA("ntdll.dll");
  if (!hNtDll) {
    printf("[x] NTDLL could not be initialized\n");
    fnNtQueryInformationProcess_ = NULL;
  
  } else {
    fnNtQueryInformationProcess_ = (pNtQueryInformationProcess) GetProcAddress(hNtDll, "NtQueryInformationProcess");
    fnNtQueryVirtualMemory_ = (pNtQueryVirtualMemory) GetProcAddress(hNtDll, "NtQueryVirtualMemory");
    if (fnNtQueryInformationProcess_ == NULL || fnNtQueryVirtualMemory_ == NULL) printf("[x] Some functions could not be dynamically initalized\n");
  }
}

ProcessCapturer::ProcessCapturer(const std::string& dump_path)
    : pid_(0), suspended_(false), is_privileged_(false), is_controller_dll_injected_(false),
    injection_failed_(true), is_mailslot_server_started_(false), mailslot_thread_handle_(NULL),
    is_controller_server_running_(false), injection_client_(0), proc_handle_(NULL),
    fnNtQueryInformationProcess_(NULL), fnNtQueryVirtualMemory_(NULL), controller_server_handle_(NULL),
    dump_(make_unique<MinidumpReader>()) {
  ProgramResult pr = dump_->Open(dump_path);
  cout << pr.GetResultInformation() << endl;
  if (pr.IsErr()) exit(1);
  pid_ = dump_->ProcessId();
}

bool ProcessCapturer::GetDumpModuleBase(const wstring& name, DWORD image_size, ULONG_PTR* base) const {
  if (!dump_) return false;
  for (const auto& m : dump_->Modules()) {
    if (m.name == name && m.size == image_size && m.base <= static_cast<ULONG_PTR>(-1)) {
      *base = static_cast<ULONG_PTR>(m.base);
      return true;
    }
  }
  return false;
}

bool ProcessCapturer::ReadExact(ULONG_PTR va, void* out, SIZE_T size) const {
  if (dump_) return va && dump_->Read(va, out, size);
  SIZE_T got = 0;
  return va && ReadProcessMemory(proc_handle_, reinterpret_cast<LPCVOID>(va), out, size, &got) && got == size;
}

bool ProcessCapturer::QueryRegion(ULONG_PTR va, MEMORY_BASIC_INFORMATION& mbi) const {
  if (dump_) return dump_->Query(va, mbi);
  return VirtualQueryEx(proc_handle_, reinterpret_cast<LPCVOID>(va), &mbi, sizeof(mbi)) != 0;
}

ProcessCapturer::~ProcessCapturer() {
  if (proc_handle_ != NULL) CloseHandle(proc_handle_);
  cout << "[cleanup] " << StopControllerServerOnProcess().GetResultInformation() << endl;
  cout << "[cleanup] " << StopMailSlotExporterOnServer().GetResultInformation() << endl;
  injection_client_.Close();
}

// TODO: add an argument for caching the thread list
error_handling::ProgramResult ProcessCapturer::EnumerateThreads(std::vector<DWORD> *TID_list) {

  if (!IsProcessAlive()) {
    return ErrorResult(PROC_NOT_ALIVE_ERR_MSG);
  }

  printf("[i] Creating process snapshot\n");
  HANDLE thread_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (thread_snapshot == INVALID_HANDLE_VALUE) {
    return ErrorResult(THREAD_SNAP_ERR_MSG);
  }

  // Errors will overwrite this variable. If there are not, the program will return this
  ProgramResult func_result = OkResult("All process's theads information retrieved");

  THREADENTRY32 thread_entry;
  thread_entry.dwSize = sizeof(THREADENTRY32);
  // A successful Thread32First returned an entry. GetLastError is not checked after it: the call does not reset
  // the last error, so ERROR_NO_MORE_FILES left by the previous enumeration (or a failed call in between) made the
  // second and later enumerations of one run fail.
  BOOL copied = Thread32First(thread_snapshot, &thread_entry);
  if (!copied) {
    func_result = ErrorResult(GetLastError() == ERROR_NO_MORE_FILES ? THREAD_SNAP_NO_INFO_ERR_MSG
                                                                     : THREAD_SNAP_FIRST_ERR_MSG);
  } else {
    do {
      if (thread_entry.th32OwnerProcessID == pid_) {
        TID_list->push_back(thread_entry.th32ThreadID);
      }
    } while (Thread32Next(thread_snapshot, &thread_entry));
  }

  // We should always close the handle
  CloseHandle(thread_snapshot);
  return func_result;
}

#include <vector>
#include <algorithm>

void RemoveCommonItems(std::vector<DWORD>& v1, const std::vector<DWORD>& v2) {
  if (v2.empty()) return;

  v1.erase(
    std::remove_if(v1.begin(), v1.end(),
      [&](int x) {
        return std::find(v2.begin(), v2.end(), x) != v2.end();
      }),
    v1.end()
  );
}

ProgramResult ProcessCapturer::PauseProcess(std::vector<DWORD> excluded_tids, bool force_pause) {
  printf("Pausing process\n");

  if (!force_pause && IsSuspended()) {
    return ErrorResult(PROC_SUSP_ERR_MSG);
  }

  // The handles of the suspended threads stay open until the last pass: while a handle is open the thread
  // object exists, so its TID cannot be given to a new thread, and a TID found in a later snapshot that is in
  // `suspended` is the same thread. A TID that is not (a new thread, or a reused TID) is opened again and
  // checked to belong to this process.
  std::map<DWORD, HANDLE> suspended;
  std::set<DWORD> gone, failed;
  const ULONGLONG start = GetTickCount64();
  int passes = 0;
  bool quiet = false;
  ProgramResult enumeration_result = OkResult("");

  while (!quiet && passes < kMaxPausePasses && GetTickCount64() - start < kMaxPauseMs) {
    vector<DWORD> thread_list;
    enumeration_result = EnumerateThreads(&thread_list);
    if (enumeration_result.IsErr()) break;
    passes++;
    RemoveCommonItems(thread_list, excluded_tids);

    quiet = true;
    std::set<DWORD> failed_now;
    for (DWORD tid : thread_list) {
      if (suspended.count(tid)) continue;

      HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid);
      if (thread == NULL) {
        const DWORD error = GetLastError();
        if (error == ERROR_INVALID_PARAMETER) {  // no thread with this TID any more: it exited
          if (gone.insert(tid).second) quiet = false;
        } else {
          printf("[%lu] Could not open thread (error %lu)\n", tid, error);
          failed_now.insert(tid);
        }
        continue;
      }
      if (GetProcessIdOfThread(thread) != pid_) {  // the TID was reused by a thread of another process
        CloseHandle(thread);
        if (gone.insert(tid).second) quiet = false;
        continue;
      }

      const DWORD count = SuspendThread(thread);
      if (count != (DWORD) -1) {
        printf("[%lu] Suspension count: %lu\n", tid, count + 1);
        suspended[tid] = thread;
        quiet = false;
        continue;
      }
      // A thread that is exiting cannot be suspended: give it a moment to finish.
      const DWORD error = GetLastError();
      if (WaitForSingleObject(thread, 50) == WAIT_OBJECT_0) {
        if (gone.insert(tid).second) quiet = false;
      } else {
        printf("[%lu] Could not suspend thread (error %lu)\n", tid, error);
        failed_now.insert(tid);
      }
      CloseHandle(thread);
    }
    failed.swap(failed_now);  // threads that still could not be suspended in the last pass
  }
  for (auto& entry : suspended) CloseHandle(entry.second);

  printf("Suspension: passes=%d suspended=%zu gone=%zu failed=%zu\n", passes, suspended.size(), gone.size(), failed.size());
  if (enumeration_result.IsErr()) return enumeration_result;
  if (!failed.empty()) return ErrorResult(THEAD_PAUSE_ERR_MSG);
  if (!quiet) return ErrorResult("Threads were still being created when the pass limit was reached");
  suspended_ = true;
  nt_paused_ = false;
  return OkResult("All process' threads paused");
}

error_handling::ProgramResult ProcessCapturer::PauseProcessNt(bool force_pause) {
  if (proc_handle_ == NULL) return ErrorResult("The handle to the process was not open");
  if (!force_pause && IsSuspended()) return ErrorResult(PROC_SUSP_ERR_MSG);
  if (fNtPauseProcess == nullptr) {
    ProgramResult exports_result = InitializeExports();
    if (exports_result.IsErr()) {
      return exports_result;
    }
  }

  HANDLE process = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid_);
  if (process == NULL) return ErrorResult("Could not open the process to pause it");
  ProgramResult func_result = OkResult("Successfully paused the process");
  NTSTATUS pause_result = fNtPauseProcess(process);
  if (pause_result < 0) {
    printf("ERROR: 0x%08lX\n", (unsigned long) pause_result);
    func_result = ErrorResult("Could not pause process using NT");
  } else {
    suspended_ = true;
    nt_paused_ = true;
  }
  CloseHandle(process);

  return func_result;
}

ProgramResult ProcessCapturer::ResumeProcess(bool force_resume) {
  printf("Resuming process\n");

  if (!force_resume && !IsSuspended()) {
    return ErrorResult(PROC_STILL_RUN_ERR_MSG);
  }

  // Suspended by NtSuspendProcess in this run: undo exactly that suspension.
  if (nt_paused_) {
    HANDLE process = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid_);
    if (process == NULL) return ErrorResult("Could not open the process to resume it");
    NTSTATUS resume_result = fNtResumeProcess(process);
    CloseHandle(process);
    if (resume_result < 0) {
      printf("ERROR: 0x%08lX\n", (unsigned long) resume_result);
      return ErrorResult("Could not resume the process using NT");
    }
    printf("[i] Resumed with NtResumeProcess\n");
    suspended_ = false;
    nt_paused_ = false;
    return OkResult("All process' threads resumed");
  }

  vector<DWORD> thread_list;
  ProgramResult enumeration_result = EnumerateThreads(&thread_list);
  if (enumeration_result.IsErr()) return enumeration_result; // Retrieve error yielded

  // Errors will overwrite this variable. If there are not, the program will return this
  ProgramResult func_result = OkResult("All process' threads resumed");

  // A failure on one thread does not stop the others from being resumed.
  for (auto thread_id : thread_list) {

    ProgramResult resume_result = ResumeSingleThread(thread_id);
    if (resume_result.IsErr()) func_result = resume_result;
  }

  if (func_result.IsOk()) suspended_ = false;
  return func_result;
}

ProgramResult ProcessCapturer::KillProcess(UINT exit_code) {

  ProgramResult func_result = OkResult("Process terminated");

  if (!IsProcessAlive()) {
    func_result = ErrorResult(PROC_NOT_ALIVE_ERR_MSG);

  } else {
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid_);
    if (process == NULL) {
      func_result = ErrorResult(PROC_OPEN_ERR_MSG);

    } else {
      bool success = TerminateProcess(process, exit_code);
      if (!success) {
        func_result = ErrorResult("Could not terminate the process");
      }
      CloseHandle(process);
    }

    suspended_ = false;
  }

  return func_result;
}

error_handling::ProgramResult ProcessCapturer::PauseSingleThread(DWORD th32ThreadID_to_pause) {

  // Get handle to thread
  HANDLE thread_handle = OpenThread(THREAD_SUSPEND_RESUME, FALSE, th32ThreadID_to_pause);
  if (thread_handle == NULL) {
    return ErrorResult(THREAD_OPEN_ERR_MSG);
  }

  // Errors will overwrite this variable. If there are not, the program will return this
  ProgramResult func_result = OkResult("Thread successfully paused");

  // Pause thread
  DWORD suspension_count = SuspendThread(thread_handle);
  if (suspension_count == (DWORD) - 1) {
    printf("[%lu] Could not suspend thread (error %lu)\n", th32ThreadID_to_pause, GetLastError());
    func_result = ErrorResult(THEAD_PAUSE_ERR_MSG);
  } else {
    printf("[%lu] Suspension count: %lu\n", th32ThreadID_to_pause, suspension_count + 1);
  }
  
  CloseHandle(thread_handle);
  return func_result;
}

error_handling::ProgramResult ProcessCapturer::ResumeSingleThread(DWORD th32ThreadID_to_resume) {

  // Obtain a handle to the thread
  HANDLE thread_handle = OpenThread(THREAD_SUSPEND_RESUME, FALSE, th32ThreadID_to_resume);
  if (thread_handle == NULL) {
    return ErrorResult(THREAD_OPEN_ERR_MSG);
  }

  // Errors will overwrite this variable. If there are not, the program will return this
  ProgramResult func_result = OkResult("Thread successfully resumed");
  
  // Reduce the suspension count to zero. ResumeThread returns the count before the call, (DWORD) -1 on
  // failure, and 0 for a thread that is not suspended (e.g. one created while the process was paused).
  printf("[%u] Reducing to zero the number of pauses\n", th32ThreadID_to_resume);
  DWORD previous_count = ResumeThread(thread_handle);
  if (previous_count == 0) printf("[%u] Not suspended\n", th32ThreadID_to_resume);
  while (previous_count != (DWORD) -1 && previous_count > 1) previous_count = ResumeThread(thread_handle);
  if (previous_count == (DWORD) -1) func_result = ErrorResult(THREAD_RESUME_ERR_MSG);

  CloseHandle(thread_handle);
  return func_result;
}

error_handling::ProgramResult ProcessCapturer::KillSingleThread(DWORD th32ThreadID_to_kill, DWORD exit_code) {

  // Get handle to thread
  HANDLE thread_handle = OpenThread(THREAD_TERMINATE, FALSE, th32ThreadID_to_kill);
  if (thread_handle == NULL) {
    return ErrorResult(THREAD_OPEN_ERR_MSG);
  }

  // Errors will overwrite this variable. If there are not, the program will return this
  ProgramResult func_result = OkResult("Thread successfully terminated");

  // Kill thread
  DWORD termination_result = TerminateThread(thread_handle, exit_code);
  if (termination_result == 0) {
    func_result = ErrorResult("Could not terminate thread");
  }

  CloseHandle(thread_handle);
  return func_result;
}

error_handling::ProgramResult ProcessCapturer::InitializeExports() {

  ProgramResult func_result = OkResult("Successfully initialized all exports");

  HMODULE ntdll_handle = GetModuleHandleA("NTDLL");
  if (ntdll_handle == NULL) {
    func_result = ErrorResult("Could not obtain a handle to NTDLL");
  
  } else {
    ProcessCapturer::fNtPauseProcess = (nt_suspend::pNtSuspendProcess) GetProcAddress(ntdll_handle, "NtSuspendProcess");
    ProcessCapturer::fNtResumeProcess = (nt_suspend::pNtResumeProcess) GetProcAddress(ntdll_handle, "NtResumeProcess");
    if (ProcessCapturer::fNtPauseProcess == NULL || ProcessCapturer::fNtResumeProcess == NULL) {
      func_result = ErrorResult("Could not initialize the NtSuspendProcess and NtResumeProcess functions");
    }
  }

  return func_result;
}

bool ProcessCapturer::IsProcessAlive() const {
  if (dump_) return false;
  bool is_alive = false;

  HANDLE process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid_);
  if (process_handle != NULL) {
    DWORD exit_code;
    bool result = GetExitCodeProcess(process_handle, &exit_code);
    if (result != 0 && exit_code == STILL_ACTIVE) {
      is_alive = true;
    }
    CloseHandle(process_handle);
  }
  return is_alive;
}

ProgramResult ProcessCapturer::GetMemoryChunk(LPCVOID start, SIZE_T size, BYTE* buffer, SIZE_T* bytes_read) {
  remote_reads_++;
  remote_read_bytes_ += size;
  if (dump_) {
    if (size == 0) return ErrorResult("Empty copy requested");
    bool ok = dump_->Read(reinterpret_cast<ULONG_PTR>(start), buffer, size);
    *bytes_read = ok ? size : 0;
    if (ok) return OkResult("Data copied");
    return ErrorResult("Range not in the dump");
  }

  if (proc_handle_ == NULL) {
    return ErrorResult(PROC_OPEN_ERR_MSG);
  }

  if (size == 0) return ErrorResult("Empty copy requested");

  ProgramResult func_result = OkResult("Data copied");

  *bytes_read = !NULL; // don't init at zero (NULL), otherwise the call won't (over)write this variable with the number of bytes read
  BOOL result = ReadProcessMemory(proc_handle_, start, reinterpret_cast<LPVOID>(buffer), size, bytes_read);
  if (result == 0) {
    func_result = ErrorResult( "Could not read process' memory. Windows error: " + error_handling::GetLastErrorAsString() );

  } else {
    if (*bytes_read > size) {
      printf("[x] Data written was bigger than buffer\n");
      exit(ERROR_BUFFER_OVERFLOW);
    }
  }

  // printf("  > COPY: [0x%p-0x%08X]\n", start, (ULONG_PTR) start + size - 1);
  return func_result;
}


void ProcessCapturer::InspectMemoryRegions() {
  MEMORY_BASIC_INFORMATION mbi;
  LPVOID address = 0;
  if (proc_handle_ == NULL) {
    printf(" [x] Could not open a HANDLE to the process.\n");
    return;
  }

  while (VirtualQueryEx(proc_handle_, address, &mbi, sizeof(mbi))) {
    printf("Base Address: 0x%p | Size: 0x%lx | State: 0x%x | Protect: 0x%x\n",
            mbi.BaseAddress, mbi.RegionSize, mbi.State, mbi.Protect);

    if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_READWRITE)) {
      printf(" --> This region is readable.\n");
    }

    address = (LPBYTE) mbi.BaseAddress + mbi.RegionSize;
  }
}

ProgramResult ProcessCapturer::StartControllerServerOnProcess() {
  if (is_controller_server_running_) return OkResult("Server already running");
  
  // Performs the injection if necessary
  auto res = InjectControllerOnProcess();
  if (res.IsErr()) return res;

  res = injection::StartControllerServer(pid_, &controller_server_handle_);
  if (res.IsOk()) is_controller_server_running_ = true;
  return res;
}

ProgramResult ProcessCapturer::StopControllerServerOnProcess(bool terminate) {
  if (!is_controller_server_running_) {
    return ErrorResult("Controller server is not running");
  }

  if (terminate) {
    if (controller_server_handle_ == NULL) 
      return ErrorResult("The handle to the server thread is not valid");
    
    BOOL result = TerminateThread(controller_server_handle_, 0);
    if (result == 0) return ErrorResult("Could not terminate remote thread");
  
  } else { // Not terminate, but send a stop signal
    auto res = injection_client_.SendRequest({
      custom_ipc::Command::kEndServer, // command
      vector<BYTE>() // data (empty)
    });

    if (res.IsErr()) return res;
  }

  is_controller_server_running_ = false;
  controller_server_handle_ = NULL;
  return OkResult("Stopped controller server");
}

ProgramResult ProcessCapturer::CopyPEB(void* peb) {
  if (dump_) {
    ULONG_PTR peb_address = reinterpret_cast<ULONG_PTR>(GetPEBLocation());
    if (!peb_address) return ErrorResult("PEB not found in the dump (no thread with a readable TEB)");
    ZeroMemory(peb, sizeof(PEB));
    if (!dump_->ReadPadded(peb_address, peb, sizeof(PEB))) return ErrorResult("PEB not in the dump");
    return OkResult("PEB successfully copied");
  }
  if (proc_handle_ == NULL) return ErrorResult("The handle to the process is not available");
  
  void* peb_address = GetPEBLocation();
  if (peb != NULL) {
    SIZE_T bytes_read = 0;
    auto buffer = vector<BYTE>(sizeof(PEB));
    ZeroMemory(buffer.data(), sizeof(PEB));

    BOOL result = ReadProcessMemory(proc_handle_, peb_address, buffer.data(), sizeof(PEB), &bytes_read);
    if (result) {
      if (bytes_read != buffer.size()) buffer.resize(bytes_read);
      memcpy_s(peb, sizeof(PEB), buffer.data(), buffer.size());
      return OkResult("PEB successfully copied");

    } else return ErrorResult("Could not read remote process memory");
  } else return ErrorResult("Could get PEB location");
}

void* ProcessCapturer::GetPEBLocation() {
  if (dump_) return reinterpret_cast<void*>(dump_->PebAddress());
  if (proc_handle_ == NULL) return nullptr;
  if (fnNtQueryInformationProcess_ == NULL) return nullptr;

  PROCESS_BASIC_INFORMATION pbi;
  NTSTATUS status = fnNtQueryInformationProcess_(proc_handle_, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);

  if (status == 0) return pbi.PebBaseAddress;
  else return nullptr;
}

ProgramResult ProcessCapturer::InjectDLLOnProcess(wstring dll_full_path) {
  // TODO: check if file exists or DLL name is valid
  return injection::InjectDLLOnProcess(pid_, dll_full_path);
}

ProgramResult ProcessCapturer::InjectControllerOnProcess() {
  if (is_controller_dll_injected_)
    return OkResult("Server was already injected");
  // In a frozen target (job object frozen) the injected thread never runs and every attempt waits for the
  // injector's 15 s timeout: after one timeout, do not inject again. Other failures are retried as before
  // (each attempt allocates in the target, so retrying keeps the target's memory as earlier versions left it).
  if (injection_failed_)
    return ErrorResult("[INJ] Injected thread timed out before on this process (frozen?), not retried");

  auto res = injection::InjectDLLOnProcess(pid_, Config::Instance().GetKeyExtractorDLLPath());
  if (res.IsOk()) is_controller_dll_injected_ = true;
  else if (res.GetResultInformation().find("did not finish") != std::string::npos) injection_failed_ = true;
  return res;
}

ProgramResult ProcessCapturer::StartMailSlotExporterOnServer() {
  auto result = injection::StartMailSlotExporter(pid_, &mailslot_thread_handle_);
  if (result.IsOk()) is_mailslot_server_started_ = true;
  return result;
}

ProgramResult ProcessCapturer::StopMailSlotExporterOnServer() {
  if (!is_mailslot_server_started_) {
    return ErrorResult("Mailslot server is not running");
  }

  if (mailslot_thread_handle_ == NULL) {
    return ErrorResult("The handle to the server thread is not valid");
  }

  BOOL result = TerminateThread(mailslot_thread_handle_, 0);
  if (result == 0) return ErrorResult("Could not terminate remote thread");
  
  is_mailslot_server_started_ = false;
  mailslot_thread_handle_ = NULL;
  return OkResult("Stopped Mailslot server");
}

ProgramResult ProcessCapturer::GetKeyBlobFromRemote(HCRYPTKEY key_handle, DWORD blob_type, vector<BYTE>& key_blob, cryptoapi::CryptoAPIProvider provider) {
  if (dump_) return ErrorResult("Offline (minidump) input: no process to export the key blob from");
  auto res = InjectControllerOnProcess(); // OK if it's already injected
  if (res.IsErr()) return res;

  res = StartControllerServerOnProcess(); // OK if it's already running
  if (res.IsErr()) return res;

  res = injection_client_.StartClient(); // OK if it's already initialized
  if (res.IsErr()) return res;

  auto key_data = custom_ipc::KeyDataMessage(key_handle, blob_type, provider);
  res = injection_client_.SendRequest({
    custom_ipc::Command::kExportKey, // command
    key_data.Serialize() // data
  });
  if (res.IsErr()) return res;

  custom_ipc::Response response;
  res = injection_client_.GetResponse(response);
  if (res.IsErr()) return res;
  
  if (response.code == custom_ipc::Result::kOk) key_blob = response.data;
  else return ErrorResult("Could not export key blob");

  return OkResult("Key blob received");
}

void ProcessCapturer::WriteBufferToFile(unsigned char* buffer, SIZE_T size, string file_name) {
  ofstream file(file_name, ios::binary);
  if (file) {
    file.write(reinterpret_cast<const char*>(buffer), size);
  } else printf("Could not open file\n");
  // ProcessCapturer::PrintMemory(buffer, size);
}

// Adds every committed, private, accessible region of the reservation that contains `address`.
// A heap segment reserves a range and commits it in pieces as it grows, so its committed part is
// not always one contiguous region; stopping at the first gap misses objects allocated later.
static void AddAllocationRegions(const ProcessCapturer& process, ULONG_PTR address, vector<HeapSegment>& heaps) {
  MEMORY_BASIC_INFORMATION mbi;
  if (!process.QueryRegion(address, mbi)) return;
  ULONG_PTR allocation = reinterpret_cast<ULONG_PTR>(mbi.AllocationBase);
  ULONG_PTR current = allocation;
  while (process.QueryRegion(current, mbi) &&
         reinterpret_cast<ULONG_PTR>(mbi.AllocationBase) == allocation) {
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
    bool readable = !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && mbi.Protect != 0;
    bool known = any_of(heaps.begin(), heaps.end(), [base](const HeapSegment& h) { return h.GetBaseAddress() == base; });
    if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && readable && !known)
      heaps.push_back(HeapSegment(base, mbi.RegionSize));
    current = base + mbi.RegionSize;
  }
}

ProgramResult ProcessCapturer::ExtendedHeapSearch(vector<HeapSegment> &heaps) {
  PEB peb; 
  ZeroMemory(&peb, sizeof(peb));
  auto res = CopyPEB(&peb);
  if (res.IsErr()) return res;
  
  // Get the base addresses of the heaps
  SIZE_T bytes_read;
  auto heaps_base_addresses = vector<void*>(peb.NumberOfHeaps);
  res = GetMemoryChunk(peb.ProcessHeaps, peb.NumberOfHeaps * sizeof(void*), (BYTE*) heaps_base_addresses.data(), &bytes_read);
  if (res.IsErr()) return res;
  sort(heaps_base_addresses.begin(), heaps_base_addresses.end()); // to ensure that we start looking from the lowest

  LPVOID address = heaps_base_addresses[0]; // start the search at the lowest heap
  auto buffer = vector<BYTE>(sizeof(nt_heap::HEAP_SEGMENT)); // allocate space for copying the heap segment
  while (true) {
    MEMORY_BASIC_INFORMATION mbi;
    if (dump_ ? !dump_->Query(reinterpret_cast<ULONG_PTR>(address), mbi)
              : fnNtQueryVirtualMemory_(proc_handle_, address, MemoryBasicInformation, &mbi, sizeof(mbi), NULL) != 0) {
      break;
    } // Stop if querying fails (end of memory space)

    /*
    if (mbi.Type != MEM_PRIVATE) { // IMAGE (DLL) OR MAPPED
      printf("[%p] Skipping image or mapped file\n", mbi.BaseAddress); 
    
    } else if (mbi.State != MEM_COMMIT) { // RESERVED OR FREE
      printf("[%p] Skipping over not commited section\n", mbi.BaseAddress); 

    } else if (mbi.Protect & PAGE_GUARD) { // STACK
      printf("[%p] Skipping page with guard\n", mbi.BaseAddress);
    */
    
    if (mbi.Type == MEM_PRIVATE && mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_GUARD)) {
      ZeroMemory(buffer.data(), sizeof(nt_heap::HEAP_SEGMENT)); // clear previous buffer contents
      SIZE_T bytes_read;
      auto result = GetMemoryChunk(mbi.BaseAddress, sizeof(nt_heap::HEAP_SEGMENT), buffer.data(), &bytes_read);

      if (result.IsOk() && bytes_read == sizeof(nt_heap::HEAP_SEGMENT)) {
        nt_heap::PHEAP_SEGMENT heap_segment = (nt_heap::PHEAP_SEGMENT) buffer.data();
        if ((void*) heap_segment->BaseAddress == mbi.BaseAddress) {
          AddAllocationRegions(*this, (ULONG_PTR) address, heaps);
        }
      } else printf("[x] Error copying the remote heap segment\n");
    }

    // next region
    address = (PVOID)((SIZE_T) mbi.BaseAddress + mbi.RegionSize);
  }
  return OkResult("Heaps enumerated successfully");
}

ProgramResult ProcessCapturer::SimpleHeapSearch(vector<HeapSegment>& heaps) {
  if (dump_) {
    printf("The Toolhelp heap list needs the live process, using the heap walk on the dump\n");
    return WalkHeapSearch(heaps);
  }
  HEAPLIST32 hl;
  HANDLE hHeapSnap = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid_);
  hl.dwSize = sizeof(HEAPLIST32);

  if ( hHeapSnap == INVALID_HANDLE_VALUE ) {
    // The Toolhelp heap list comes from RtlQueryProcessDebugInformation, which runs a thread inside the
    // target to read its heaps. In a frozen job that thread cannot run and the snapshot fails (error 23).
    // The heap walk reads the heap structures from outside the target and works on frozen processes.
    printf ("CreateToolhelp32Snapshot failed (%d), falling back to the heap walk\n", GetLastError());
    return WalkHeapSearch(heaps);
  }

  ProgramResult func_result = OkResult("Heap enumerated successfully");
  if( Heap32ListFirst(hHeapSnap, &hl)) {
    do {
      HEAPENTRY32 he;
      ZeroMemory(&he, sizeof(HEAPENTRY32));
      he.dwSize = sizeof(HEAPENTRY32);

      if( Heap32First(&he, pid_, hl.th32HeapID )) {
        // The heap handle is the base of its first segment; the first block may lie elsewhere.
        size_t before = heaps.size();
        AddAllocationRegions(*this, (ULONG_PTR) hl.th32HeapID, heaps);
        AddAllocationRegions(*this, (ULONG_PTR) he.dwAddress, heaps);
        if (heaps.size() == before) printf(" [x] Failed to acquire heap region size or base address\n");
      } else printf(" [x] Failed to query one of the heaps");

      hl.dwSize = sizeof(HEAPLIST32);
    } while ( Heap32ListNext(hHeapSnap, &hl) );
  
  } else { 
    printf ("Cannot list first heap (%d)\n", GetLastError());
    func_result = ErrorResult("Cannot list first heap");
  }
   
  CloseHandle(hHeapSnap);
  return func_result;
}

namespace {

// Public-symbol offsets of ntdll (Windows 10 22H2 and Windows 11 24H2 agree on these fields). KeyReaper reads
// the heaps of its own bitness: the x86 build scans WoW64 processes through their 32-bit PEB.
#ifdef _WIN64
constexpr ULONG_PTR kSegSignature = 0x10;     // _HEAP_SEGMENT.SegmentSignature (_SEGMENT_HEAP.Signature too)
constexpr ULONG_PTR kSegListEntry = 0x18;     // _HEAP_SEGMENT.SegmentListEntry
constexpr ULONG_PTR kSegHeap = 0x28;          // _HEAP_SEGMENT.Heap
constexpr ULONG_PTR kSegBase = 0x30;          // _HEAP_SEGMENT.BaseAddress
constexpr ULONG_PTR kSegLastValid = 0x48;     // _HEAP_SEGMENT.LastValidEntry
constexpr ULONG_PTR kHeapSignature = 0x98;    // _HEAP.Signature
constexpr ULONG_PTR kHeapVirtualAllocd = 0x110;  // _HEAP.VirtualAllocdBlocks
constexpr ULONG_PTR kHeapSegmentList = 0x120;    // _HEAP.SegmentList
#else
constexpr ULONG_PTR kSegSignature = 0x08;
constexpr ULONG_PTR kSegListEntry = 0x10;
constexpr ULONG_PTR kSegHeap = 0x18;
constexpr ULONG_PTR kSegBase = 0x1C;
constexpr ULONG_PTR kSegLastValid = 0x28;
constexpr ULONG_PTR kHeapSignature = 0x60;
constexpr ULONG_PTR kHeapVirtualAllocd = 0x9C;
constexpr ULONG_PTR kHeapSegmentList = 0xA4;
#endif
constexpr ULONG kSegmentSignatureValue = 0xFFEEFFEE;
constexpr ULONG kHeapSignatureValue = 0xEEFFEEFF;
constexpr ULONG kSegmentHeapSignatureValue = 0xDDEEDDEE;
constexpr size_t kMaxListEntries = 100000;
// Captured ranges are copied in pieces of at most kMaxCopy bytes (a 32-bit KeyReaper cannot hold a
// multi-GiB large block in one buffer); consecutive pieces overlap so that no object is split.
constexpr SIZE_T kMaxCopy = 64 << 20;
constexpr SIZE_T kCopyOverlap = 64 << 10;

using Ranges = vector<pair<ULONG_PTR, ULONG_PTR>>;

bool ReadRemote(const ProcessCapturer& process, ULONG_PTR va, void* out, SIZE_T size) {
  return process.ReadExact(va, out, size);
}

template <typename T>
bool ReadRemote(const ProcessCapturer& process, ULONG_PTR va, T* out) { return ReadRemote(process, va, out, sizeof(T)); }

bool Readable(const MEMORY_BASIC_INFORMATION& mbi) {
  return mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect != 0 &&
         !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS));
}

// Merges the ranges, then cuts them into copy pieces; returns the number of merged ranges.
size_t AppendPieces(Ranges ranges, vector<HeapSegment>& heaps) {
  sort(ranges.begin(), ranges.end());
  Ranges merged;
  for (auto& r : ranges) {
    if (!merged.empty() && r.first <= merged.back().second) merged.back().second = max(merged.back().second, r.second);
    else merged.push_back(r);
  }
  for (auto [lo, hi] : merged) {
    while (true) {
      SIZE_T n = min<SIZE_T>(hi - lo, kMaxCopy);
      heaps.push_back(HeapSegment(lo, n));
      if (lo + n >= hi) break;
      lo += n - kCopyOverlap;
    }
  }
  return merged.size();
}

// Committed, private, readable parts of [lo, hi).
void AddCommitted(const ProcessCapturer& process, ULONG_PTR lo, ULONG_PTR hi, Ranges& out) {
  MEMORY_BASIC_INFORMATION mbi;
  for (ULONG_PTR va = lo; va < hi && process.QueryRegion(va, mbi);) {
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress), end = base + mbi.RegionSize;
    if (Readable(mbi)) out.emplace_back(max(base, lo), min(end, hi));
    va = end;
  }
}

// Committed, private, readable parts of the VirtualAlloc reservation that contains `va`.
void AddReservation(const ProcessCapturer& process, ULONG_PTR va, Ranges& out) {
  MEMORY_BASIC_INFORMATION mbi;
  if (!process.QueryRegion(va, mbi)) return;
  ULONG_PTR allocation = reinterpret_cast<ULONG_PTR>(mbi.AllocationBase);
  for (ULONG_PTR cur = allocation;
       process.QueryRegion(cur, mbi) &&
       reinterpret_cast<ULONG_PTR>(mbi.AllocationBase) == allocation;
       cur = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress) + mbi.RegionSize) {
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
    if (Readable(mbi)) out.emplace_back(base, base + mbi.RegionSize);
  }
}

// Flinks of the LIST_ENTRY ring at `head` (the head excluded); stops at the first broken Blink.
vector<ULONG_PTR> WalkList(const ProcessCapturer& process, ULONG_PTR head) {
  vector<ULONG_PTR> out;
  ULONG_PTR prev = head, cur = 0, back = 0;
  if (!ReadRemote(process, head, &cur)) return out;
  while (cur && cur != head && out.size() < kMaxListEntries) {
    if (!ReadRemote(process, cur + sizeof(ULONG_PTR), &back) || back != prev) {
      printf(" [!] Heap list at %p: broken link at %p\n", (void*) head, (void*) cur);
      break;
    }
    out.push_back(cur);
    prev = cur;
    if (!ReadRemote(process, cur, &cur)) break;
  }
  return out;
}

// _SEGMENT_HEAP, from the ntdll public symbols of Windows 10 22H2, 11 23H2 and 11 24H2 (System32 and SysWOW64):
//   SegContexts[2]: x64 at 0x100 (Windows 10) or 0x140 (Windows 11 23H2, 24H2), 0xc0 bytes each;
//                   x86 at 0x100 on all three builds, 0x80 bytes each.
//   _HEAP_SEG_CONTEXT: SegmentMask +0, Heap +0x38 (x86 +0x24), SegmentListHead +0x48 (x86 +0x44).
//   LargeAllocMetadata (_RTL_RB_TREE: Root +0, Min with the Encoded bit +ptr): 0x48 (x86 0x44).
//   _HEAP_LARGE_ALLOC_DATA: TreeNode (Children[0] +0, Children[1] +ptr), VirtualAddress +3*ptr (low 16 bits:
//   UnusedBytes), AllocatedPages in the bits 12 and up of the word at +4*ptr.
// The SegContexts offset is not taken from the build number: the walk uses the first candidate whose two
// contexts point back to the heap, so a build with an unknown offset is reported instead of misread.
#ifdef _WIN64
constexpr ULONG_PTR kSegContextOffsets[] = {0x100, 0x140};
constexpr ULONG_PTR kSegContextSize = 0xC0, kSegCtxHeap = 0x38, kSegCtxList = 0x48, kSegLargeAlloc = 0x48;
#else
constexpr ULONG_PTR kSegContextOffsets[] = {0x100, 0x140};
constexpr ULONG_PTR kSegContextSize = 0x80, kSegCtxHeap = 0x24, kSegCtxList = 0x44, kSegLargeAlloc = 0x44;
#endif
constexpr ULONG_PTR kPtr = sizeof(ULONG_PTR);
constexpr ULONG_PTR kPageSize = 0x1000;

// Address of SegContexts[0] of the segment heap at `heap` (the first candidate offset whose two contexts
// point back to the heap), or 0.
ULONG_PTR FindSegContexts(const ProcessCapturer& process, ULONG_PTR heap) {
  for (ULONG_PTR offset : kSegContextOffsets) {
    bool ok = true;
    for (int i = 0; i < 2 && ok; i++) {
      ULONG_PTR owner = 0;
      ok = ReadRemote(process, heap + offset + i * kSegContextSize + kSegCtxHeap, &owner) && owner == heap;
    }
    if (ok) return heap + offset;
  }
  return 0;
}

// Committed, private, readable parts of [lo, hi) that belong to the allocation containing `lo`.
void AddCommittedInAllocation(const ProcessCapturer& process, ULONG_PTR lo, ULONG_PTR hi, Ranges& out) {
  MEMORY_BASIC_INFORMATION mbi;
  if (!process.QueryRegion(lo, mbi)) return;
  ULONG_PTR allocation = reinterpret_cast<ULONG_PTR>(mbi.AllocationBase);
  for (ULONG_PTR va = lo; va < hi && process.QueryRegion(va, mbi) &&
                          reinterpret_cast<ULONG_PTR>(mbi.AllocationBase) == allocation;) {
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress), end = base + mbi.RegionSize;
    if (Readable(mbi)) out.emplace_back(max(base, lo), min(end, hi));
    va = end;
  }
}

// Large allocations of a segment heap: an _RTL_RB_TREE of _HEAP_LARGE_ALLOC_DATA. In an encoded tree the
// root is stored XORed with the address of the tree and each child XORed with the address of its parent node.
// A block need not start its allocation: the heap places it at an aligned address inside a larger reservation
// whose head may hold heap metadata or a segment. A node counts if its VirtualAddress lies in readable private
// memory and its AllocatedPages is not zero; the block's pages are taken within that allocation. Returns false
// if no node counts.
bool WalkLargeAllocs(const ProcessCapturer& process, ULONG_PTR tree, bool encoded, Ranges& out, size_t& large) {
  ULONG_PTR root = 0;
  if (!ReadRemote(process, tree, &root) || !root) return true;  // no large allocation
  if (encoded) root ^= tree;
  vector<ULONG_PTR> stack{root};
  set<ULONG_PTR> seen;
  size_t valid = 0;
  while (!stack.empty() && seen.size() < kMaxListEntries) {
    ULONG_PTR node = stack.back(), va = 0, bits = 0;
    MEMORY_BASIC_INFORMATION mbi;
    stack.pop_back();
    if (!node || !seen.insert(node).second) continue;
    if (!ReadRemote(process, node + 3 * kPtr, &va) || !ReadRemote(process, node + 4 * kPtr, &bits)) continue;
    va &= ~static_cast<ULONG_PTR>(0xFFFF);
    ULONG_PTR pages = bits >> 12;
    if (!va || !pages || pages > (~va >> 12) || !process.QueryRegion(va, mbi) || !Readable(mbi)) continue;
    AddCommittedInAllocation(process, va, va + pages * kPageSize, out);
    large++;
    valid++;
    for (int i = 0; i < 2; i++) {
      ULONG_PTR child = 0;
      if (ReadRemote(process, node + i * kPtr, &child) && child) stack.push_back(encoded ? child ^ node : child);
    }
  }
  return valid > 0;
}

void WalkSegmentHeap(const ProcessCapturer& process, ULONG_PTR heap, Ranges& out, size_t& segments, size_t& large) {
  ULONG_PTR contexts = FindSegContexts(process, heap);
  if (!contexts) {
    printf(" [!] Segment heap %p: SegContexts not found at a known offset\n", (void*) heap);
  } else {
    for (int i = 0; i < 2; i++) {
      ULONG_PTR ctx = contexts + i * kSegContextSize, mask = 0;
      if (!ReadRemote(process, ctx, &mask)) continue;
      for (ULONG_PTR segment : WalkList(process, ctx + kSegCtxList)) {
        AddCommitted(process, segment, segment + (~mask + 1), out);
        segments++;
      }
    }
  }
  ULONG_PTR min_node = 0;
  if (!ReadRemote(process, heap + kSegLargeAlloc + kPtr, &min_node)) return;
  if (!WalkLargeAllocs(process, heap + kSegLargeAlloc, min_node & 1, out, large))
    printf(" [!] Segment heap %p: large-allocation tree not readable\n", (void*) heap);
}

}  // namespace

ProgramResult ProcessCapturer::WalkHeapSearch(vector<HeapSegment>& heaps) {
  PEB peb;
  ZeroMemory(&peb, sizeof(peb));
  auto res = CopyPEB(&peb);
  if (res.IsErr()) return res;

  // Heaps: PEB.ProcessHeaps, plus every allocation base that starts with a heap header, plus every segment
  // heap at a 64 KiB boundary inside a larger allocation whose segment contexts point back to it. On Windows
  // 11 24H2 PEB.ProcessHeaps does not list every heap of the process, and a heap made by HeapCreate can lie in
  // the reservation of the process heap.
  set<ULONG_PTR> from_peb, all;
  vector<ULONG_PTR> listed(peb.NumberOfHeaps);
  if (peb.NumberOfHeaps &&
      ReadRemote(*this, reinterpret_cast<ULONG_PTR>(peb.ProcessHeaps), listed.data(), listed.size() * sizeof(ULONG_PTR)))
    from_peb.insert(listed.begin(), listed.end());
  all = from_peb;
  MEMORY_BASIC_INFORMATION mbi;
  for (ULONG_PTR va = 0; QueryRegion(va, mbi);) {
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress), next = base + mbi.RegionSize;
    ULONG sig = 0, heap_sig = 0;
    ULONG_PTR owner = 0;
    ULONG_PTR allocation = reinterpret_cast<ULONG_PTR>(mbi.AllocationBase);
    if (base == allocation && Readable(mbi) &&
        ReadRemote(*this, base + kSegSignature, &sig) &&
        (sig == kSegmentHeapSignatureValue ||
         (sig == kSegmentSignatureValue && ReadRemote(*this, base + kSegHeap, &owner) && owner == base &&
          ReadRemote(*this, base + kHeapSignature, &heap_sig) && heap_sig == kHeapSignatureValue)))
      all.insert(base);
    if (Readable(mbi)) {
      ULONG_PTR c = max((base + 0xFFFF) & ~static_cast<ULONG_PTR>(0xFFFF), allocation + 0x10000);
      for (; c < next; c += 0x10000)
        if (ReadRemote(*this, c + kSegSignature, &sig) && sig == kSegmentHeapSignatureValue && FindSegContexts(*this, c))
          all.insert(c);
    }
    if (next <= va) break;
    va = next;
  }

  Ranges ranges;
  size_t nt = 0, segment_heaps = 0, segments = 0, large = 0;
  for (ULONG_PTR heap : all) {
    ULONG sig = 0;
    if (!QueryRegion(heap, mbi) || mbi.Type != MEM_PRIVATE ||
        !ReadRemote(*this, heap + kSegSignature, &sig))
      continue;  // heaps in mapped sections (CSR port heap) are not read, as in the other modes
    if (sig == kSegmentHeapSignatureValue) {
      segment_heaps++;
      AddReservation(*this, heap, ranges);
      WalkSegmentHeap(*this, heap, ranges, segments, large);
      continue;
    }
    ULONG heap_sig = 0;
    if (sig != kSegmentSignatureValue || !ReadRemote(*this, heap + kHeapSignature, &heap_sig) ||
        heap_sig != kHeapSignatureValue) {
      printf(" [!] %p is not a heap (signature %08lX)\n", (void*) heap, sig);
      continue;
    }
    nt++;
    size_t before = ranges.size();
    for (ULONG_PTR entry : WalkList(*this, heap + kHeapSegmentList)) {
      ULONG_PTR segment = entry - kSegListEntry, owner = 0, base = 0, last = 0;
      ULONG seg_sig = 0;
      if (!ReadRemote(*this, segment + kSegSignature, &seg_sig) || seg_sig != kSegmentSignatureValue ||
          !ReadRemote(*this, segment + kSegHeap, &owner) || owner != heap ||
          !ReadRemote(*this, segment + kSegBase, &base) || !ReadRemote(*this, segment + kSegLastValid, &last)) {
        printf(" [!] Heap %p: bad segment at %p\n", (void*) heap, (void*) segment);
        continue;
      }
      AddCommitted(*this, base, last, ranges);
      segments++;
    }
    if (ranges.size() == before) AddReservation(*this, heap, ranges);  // segment list unreadable
    for (ULONG_PTR entry : WalkList(*this, heap + kHeapVirtualAllocd)) {
      AddReservation(*this, entry, ranges);  // the entry lies inside its block's reservation
      large++;
    }
  }

  size_t merged = AppendPieces(move(ranges), heaps);
  printf("[i] Heap walk: %zu heaps (%zu in the PEB), %zu NT heaps, %zu segment heaps, %zu segments, %zu large blocks, %zu ranges\n",
         all.size(), from_peb.size(), nt, segment_heaps, segments, large, merged);
  if (heaps.empty()) return ErrorResult("No heap found");
  return OkResult("Heaps enumerated successfully");
}

ProgramResult ProcessCapturer::PrivateMemorySearch(vector<HeapSegment>& heaps) {
  if (dump_ && !dump_->HasMemoryInfo())
    return ErrorResult("--scope private needs the region map of the dump (MiniDumpWithFullMemoryInfo)");
  Ranges ranges;
  SIZE_T bytes = 0;
  MEMORY_BASIC_INFORMATION mbi;
  for (ULONG_PTR va = 0; QueryRegion(va, mbi);) {
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress), next = base + mbi.RegionSize;
    DWORD protection = mbi.Protect & 0xFF;  // without the PAGE_GUARD, PAGE_NOCACHE and PAGE_WRITECOMBINE modifiers
    bool writable = protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
                    protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && writable && !(mbi.Protect & PAGE_GUARD)) {
      ranges.emplace_back(base, next);
      bytes += mbi.RegionSize;
    }
    if (next <= va) break;
    va = next;
  }
  size_t regions = ranges.size();
  size_t merged = AppendPieces(move(ranges), heaps);
  printf("[i] Private writable memory: %zu regions, %zu ranges, 0x%zX bytes\n", regions, merged, (size_t) bytes);
  if (heaps.empty()) return ErrorResult("No private writable memory found");
  return OkResult("Private memory enumerated successfully");
}

ProgramResult ProcessCapturer::EnumerateHeaps(vector<HeapSegment>& heaps, HeapEnumeration mode) {
  printf("Getting heaps\n");

  switch (mode) {
    case HeapEnumeration::kExtended: return ExtendedHeapSearch(heaps);  // memory regions with a heap segment header
    case HeapEnumeration::kToolhelp: return SimpleHeapSearch(heaps);    // Toolhelp heap snapshot (CreateToolhelp32Snapshot)
    case HeapEnumeration::kPrivate: return PrivateMemorySearch(heaps);  // all private writable memory (--scope private)
    default: return WalkHeapSearch(heaps);                              // heap structures
  }
}

ProgramResult ProcessCapturer::CopyHeapData(HeapSegment heap_to_copy, vector<BYTE>* buffer) { 
  if (dump_) {
    buffer->resize(heap_to_copy.GetSize());
    dump_->ReadPadded(heap_to_copy.GetBaseAddress(), buffer->data(), buffer->size());
    return OkResult("Heap copied succcessfully");
  }
  if (!proc_handle_) return ErrorResult("Failed to open process handle");

  buffer->resize(heap_to_copy.GetSize());
  MemReadDumb(proc_handle_, heap_to_copy.GetBaseAddress(), buffer->data(), buffer->size());

  return OkResult("Heap copied succcessfully");
}

// https://learn.microsoft.com/en-us/windows/win32/secauthz/enabling-and-disabling-privileges-in-c--
error_handling::ProgramResult ProcessCapturer::ObtainSeDebug() {
  
  ProgramResult func_result = OkResult("Process obtained SeDebugPrivilege successfully");

  HANDLE token;
  bool success = OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token);
  if (success) {
    TOKEN_PRIVILEGES new_privilege;
    PRIVILEGE_SET privilegeSet;
    LUID luid;
    // https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants
    bool success = LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid);

    if (success) {
      
      privilegeSet.PrivilegeCount = 1;
      privilegeSet.Privilege[0].Luid = luid;
      privilegeSet.Privilege[0].Attributes = SE_PRIVILEGE_ENABLED;
      privilegeSet.Control = PRIVILEGE_SET_ALL_NECESSARY;

      BOOL privilege_found = false;
      if (!PrivilegeCheck(token, &privilegeSet, &privilege_found)) {
        printf("PrivilegeCheck failed. Error: %lu. Trying to elevate\n", GetLastError());
        privilege_found = false;
      }

      if (privilege_found) {
        is_privileged_ = true;
        func_result = OkResult("Privilege already owned");

      } else {
        new_privilege.PrivilegeCount = 1;
        new_privilege.Privileges[0].Luid = luid;
        new_privilege.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        success = AdjustTokenPrivileges(token, FALSE, &new_privilege, sizeof(TOKEN_PRIVILEGES), NULL, NULL);
        if (success && GetLastError() == ERROR_SUCCESS) {
          is_privileged_ = true;
          
        } else {
          func_result = ErrorResult("Could not obtain SeDebugPrivilege");
        }
      }
    } else {
      func_result = ErrorResult("Could not retrieve token information");
    }

    CloseHandle(token);

  } else {
    func_result = ErrorResult("Could not open process token");
  }

  return func_result;
}

bool ProcessCapturer::IsPrivileged() const {
  return is_privileged_;
}

void ProcessCapturer::PrintMemory(unsigned char* buffer, SIZE_T num_of_bytes, ULONG_PTR starting_visual_address) {
  printf("            0           4           8           C");
  for (size_t i = 0; i < num_of_bytes; i++) {
    if (i % 16 == 0) {
      printf("\n [%p] ", (void*) (i + (ULONG_PTR) starting_visual_address));
    }
    printf("%02X ", buffer[i]);
  } printf("\n");
}

bool ProcessCapturer::IsSuspended() const {
  return suspended_;
}

DWORD ProcessCapturer::GetPid() const {
  return pid_;
}

} // namespace process_manipulation