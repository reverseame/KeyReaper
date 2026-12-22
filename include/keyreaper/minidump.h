#ifndef MINIDUMP_H
#define MINIDUMP_H
#include <windows.h>
#include <string>
#include <vector>

#include "program_result.h"

namespace process_manipulation {

/**
 * Read-only view of a full-memory Windows minidump (MiniDumpWithFullMemory) for the offline mode (scan --dump):
 * process memory from the Memory64List, the region map from the MemoryInfoList (MiniDumpWithFullMemoryInfo),
 * the TEBs of the ThreadList and the ModuleList. Addresses are those of the dumped process. The 32-bit build
 * sees the part of the address space below 4 GiB, as a 32-bit KeyReaper sees a live WoW64 process.
 */
class MinidumpReader {
 public:
  struct Module {
    ULONG64 base;
    ULONG32 size;
    std::wstring name;  // file name, lower case
  };

  MinidumpReader() = default;
  ~MinidumpReader();
  MinidumpReader(const MinidumpReader&) = delete;
  MinidumpReader& operator=(const MinidumpReader&) = delete;

  error_handling::ProgramResult Open(const std::string& path);

  /** Copies [va, va + size); false unless every byte is in the dump (ReadProcessMemory semantics). */
  bool Read(ULONG64 va, void* out, size_t size) const;
  /** Copies the bytes of [va, va + size) that are in the dump and zero-fills the rest. Returns the bytes found. */
  size_t ReadPadded(ULONG64 va, void* out, size_t size) const;
  /** VirtualQueryEx over the dumped address space: the region holding `va`, from its page on. */
  bool Query(ULONG_PTR va, MEMORY_BASIC_INFORMATION& mbi) const;

  /** True when the dump has a MemoryInfoList; otherwise region attributes are inferred from the memory ranges. */
  bool HasMemoryInfo() const { return has_memory_info_; }
  /**
   * PEB of the bitness of this build, found through the TEBs of the thread list: the 64-bit build returns the
   * 64-bit PEB; the 32-bit build returns the 32-bit PEB of a WoW64 process (from the 64-bit TEB's WowTebOffset
   * when the dump was written by a 64-bit tool) or the PEB of a 32-bit process. 0 when not found.
   */
  ULONG_PTR PebAddress() const;
  const std::vector<Module>& Modules() const { return modules_; }
  DWORD ProcessId() const { return pid_; }
  ULONG64 MemoryBytes() const { return memory_bytes_; }

 private:
  struct Range { ULONG64 va, size, offset; };
  bool ReadFileAt(ULONG64 offset, void* out, size_t size) const;
  template <typename T> bool Get(ULONG64 va, T* out) const { return Read(va, out, sizeof(T)); }

  HANDLE file_ = INVALID_HANDLE_VALUE;
  std::vector<Range> ranges_;                  // Memory64List, sorted by address
  std::vector<MEMORY_BASIC_INFORMATION> info_; // region map (below 4 GiB in the 32-bit build), sorted
  std::vector<ULONG64> tebs_;
  std::vector<Module> modules_;
  DWORD pid_ = 0;
  ULONG64 memory_bytes_ = 0;
  bool has_memory_info_ = false;
};

}  // namespace process_manipulation

#endif
