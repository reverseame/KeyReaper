// Offline input (scan --dump): a full-memory minidump read as if it were the process. See minidump.h.
#include "minidump.h"

#include <dbghelp.h>

#include <algorithm>
#include <cstring>
#include <cwctype>

using namespace std;
using namespace error_handling;

namespace process_manipulation {

namespace {
#ifdef _WIN64
constexpr ULONG64 kAddressLimit = ~0ULL;
#else
constexpr ULONG64 kAddressLimit = 1ULL << 32;  // the 32-bit build sees the dumped process below 4 GiB
#endif
constexpr ULONG64 kPage = 0x1000;
}  // namespace

MinidumpReader::~MinidumpReader() {
  if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
}

bool MinidumpReader::ReadFileAt(ULONG64 offset, void* out, size_t size) const {
  BYTE* p = static_cast<BYTE*>(out);
  while (size) {
    DWORD want = static_cast<DWORD>(min<size_t>(size, 1 << 30)), got = 0;
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    if (!ReadFile(file_, p, want, &got, &ov) || got != want) return false;
    p += got;
    offset += got;
    size -= got;
  }
  return true;
}

ProgramResult MinidumpReader::Open(const string& path) {
  file_ = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file_ == INVALID_HANDLE_VALUE) return ErrorResult("Could not open the dump: " + GetLastErrorAsString());

  MINIDUMP_HEADER header{};
  if (!ReadFileAt(0, &header, sizeof(header)) || header.Signature != MINIDUMP_SIGNATURE)
    return ErrorResult("Not a minidump: " + path);
  vector<MINIDUMP_DIRECTORY> streams(header.NumberOfStreams);
  if (!streams.empty() &&
      !ReadFileAt(header.StreamDirectoryRva, streams.data(), streams.size() * sizeof(MINIDUMP_DIRECTORY)))
    return ErrorResult("Truncated minidump stream directory");

  bool has_memory64 = false;
  vector<MINIDUMP_MEMORY_INFO> infos;
  for (const auto& s : streams) {
    const ULONG64 rva = s.Location.Rva;
    switch (s.StreamType) {
      case Memory64ListStream: {
        struct { ULONG64 count; RVA64 base; } list{};  // MINIDUMP_MEMORY64_LIST without its trailing array
        if (!ReadFileAt(rva, &list, sizeof(list))) break;
        vector<MINIDUMP_MEMORY_DESCRIPTOR64> d(static_cast<size_t>(list.count));
        if (!d.empty() && !ReadFileAt(rva + sizeof(list), d.data(), d.size() * sizeof(MINIDUMP_MEMORY_DESCRIPTOR64)))
          return ErrorResult("Truncated Memory64List");
        ULONG64 offset = list.base;
        for (const auto& r : d) {
          if (r.StartOfMemoryRange < kAddressLimit && r.DataSize)
            ranges_.push_back({r.StartOfMemoryRange, min(r.DataSize, kAddressLimit - r.StartOfMemoryRange), offset});
          memory_bytes_ += r.DataSize;
          offset += r.DataSize;
        }
        has_memory64 = true;
        break;
      }
      case MemoryInfoListStream: {
        MINIDUMP_MEMORY_INFO_LIST list{};
        if (!ReadFileAt(rva, &list, sizeof(list)) || list.SizeOfEntry < sizeof(MINIDUMP_MEMORY_INFO)) break;
        infos.resize(static_cast<size_t>(list.NumberOfEntries));
        for (size_t i = 0; i < infos.size(); i++)
          if (!ReadFileAt(rva + list.SizeOfHeader + i * list.SizeOfEntry, &infos[i], sizeof(MINIDUMP_MEMORY_INFO)))
            return ErrorResult("Truncated MemoryInfoList");
        has_memory_info_ = true;
        break;
      }
      case ThreadListStream: {
        ULONG32 n = 0;
        if (!ReadFileAt(rva, &n, sizeof(n))) break;
        vector<MINIDUMP_THREAD> t(n);
        if (n && ReadFileAt(rva + sizeof(n), t.data(), n * sizeof(MINIDUMP_THREAD)))
          for (const auto& th : t) tebs_.push_back(th.Teb);
        break;
      }
      case ModuleListStream: {
        ULONG32 n = 0;
        if (!ReadFileAt(rva, &n, sizeof(n))) break;
        vector<MINIDUMP_MODULE> m(n);
        if (!n || !ReadFileAt(rva + sizeof(n), m.data(), n * sizeof(MINIDUMP_MODULE))) break;
        for (const auto& mod : m) {
          ULONG32 bytes = 0;
          if (!ReadFileAt(mod.ModuleNameRva, &bytes, sizeof(bytes)) || bytes > 0x10000) continue;
          wstring name(bytes / sizeof(WCHAR), L'\0');
          if (!name.empty() && !ReadFileAt(mod.ModuleNameRva + sizeof(bytes), name.data(), bytes)) continue;
          name = name.substr(name.find_last_of(L"\\/") + 1);
          transform(name.begin(), name.end(), name.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
          modules_.push_back({mod.BaseOfImage, mod.SizeOfImage, name});
        }
        break;
      }
      case MiscInfoStream: {
        MINIDUMP_MISC_INFO misc{};
        if (s.Location.DataSize >= sizeof(misc) && ReadFileAt(rva, &misc, sizeof(misc)) &&
            (misc.Flags1 & MINIDUMP_MISC1_PROCESS_ID))
          pid_ = misc.ProcessId;
        break;
      }
      default:
        break;
    }
  }
  if (!has_memory64) return ErrorResult("The dump has no Memory64List: write it with MiniDumpWithFullMemory");
  sort(ranges_.begin(), ranges_.end(), [](const Range& a, const Range& b) { return a.va < b.va; });

  if (has_memory_info_) {
    for (const auto& i : infos) {
      if (i.BaseAddress >= kAddressLimit || !i.RegionSize) continue;
      MEMORY_BASIC_INFORMATION m{};
      m.BaseAddress = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(i.BaseAddress));
      m.AllocationBase = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(i.AllocationBase));
      m.AllocationProtect = i.AllocationProtect;
      m.RegionSize = static_cast<SIZE_T>(min(i.RegionSize, kAddressLimit - i.BaseAddress));
      m.State = i.State;
      m.Protect = i.Protect;
      m.Type = i.Type;
      info_.push_back(m);
    }
  } else {
    // No region map: each run of contiguous dumped memory becomes one committed, private, read-write allocation.
    for (const auto& r : ranges_) {
      ULONG_PTR va = static_cast<ULONG_PTR>(r.va);
      if (!info_.empty() && reinterpret_cast<ULONG_PTR>(info_.back().BaseAddress) + info_.back().RegionSize == va) {
        info_.back().RegionSize += static_cast<SIZE_T>(r.size);
        continue;
      }
      MEMORY_BASIC_INFORMATION m{};
      m.BaseAddress = m.AllocationBase = reinterpret_cast<PVOID>(va);
      m.AllocationProtect = m.Protect = PAGE_READWRITE;
      m.RegionSize = static_cast<SIZE_T>(r.size);
      m.State = MEM_COMMIT;
      m.Type = MEM_PRIVATE;
      info_.push_back(m);
    }
    printf(" [!] The dump has no MemoryInfoList (MiniDumpWithFullMemoryInfo): region types are inferred\n");
  }
  sort(info_.begin(), info_.end(), [](const MEMORY_BASIC_INFORMATION& a, const MEMORY_BASIC_INFORMATION& b) {
    return a.BaseAddress < b.BaseAddress;
  });
  return OkResult("Dump opened: " + to_string(ranges_.size()) + " memory ranges, " + to_string(info_.size()) +
                  " regions, " + to_string(tebs_.size()) + " threads, " + to_string(modules_.size()) + " modules");
}

bool MinidumpReader::Read(ULONG64 va, void* out, size_t size) const {
  if (!size) return false;
  auto it = upper_bound(ranges_.begin(), ranges_.end(), va, [](ULONG64 v, const Range& r) { return v < r.va; });
  if (it == ranges_.begin()) return false;
  --it;
  BYTE* p = static_cast<BYTE*>(out);
  ULONG64 cur = va;
  while (size) {
    if (it == ranges_.end() || cur < it->va || cur - it->va >= it->size) return false;
    size_t n = static_cast<size_t>(min<ULONG64>(size, it->size - (cur - it->va)));
    if (!ReadFileAt(it->offset + (cur - it->va), p, n)) return false;
    p += n;
    cur += n;
    size -= n;
    ++it;
  }
  return true;
}

size_t MinidumpReader::ReadPadded(ULONG64 va, void* out, size_t size) const {
  memset(out, 0, size);
  ULONG64 end = va + size < va ? ~0ULL : va + size;
  auto it = upper_bound(ranges_.begin(), ranges_.end(), va, [](ULONG64 v, const Range& r) { return v < r.va; });
  if (it != ranges_.begin() && prev(it)->va + prev(it)->size > va) --it;
  size_t found = 0;
  for (; it != ranges_.end() && it->va < end; ++it) {
    ULONG64 lo = max(va, it->va), hi = min(end, it->va + it->size);
    BYTE* dst = static_cast<BYTE*>(out) + (lo - va);
    if (ReadFileAt(it->offset + (lo - it->va), dst, static_cast<size_t>(hi - lo))) found += static_cast<size_t>(hi - lo);
    else memset(dst, 0, static_cast<size_t>(hi - lo));
  }
  return found;
}

bool MinidumpReader::Query(ULONG_PTR va, MEMORY_BASIC_INFORMATION& mbi) const {
  ULONG_PTR page = va & ~static_cast<ULONG_PTR>(kPage - 1);
  auto it = upper_bound(info_.begin(), info_.end(), page, [](ULONG_PTR v, const MEMORY_BASIC_INFORMATION& m) {
    return v < reinterpret_cast<ULONG_PTR>(m.BaseAddress);
  });
  if (it != info_.begin()) {
    const auto& m = *prev(it);
    ULONG_PTR base = reinterpret_cast<ULONG_PTR>(m.BaseAddress);
    if (page - base < m.RegionSize) {
      mbi = m;
      mbi.BaseAddress = reinterpret_cast<PVOID>(page);
      mbi.RegionSize = m.RegionSize - (page - base);
      return true;
    }
  }
  if (it == info_.end()) return false;  // past the last region
  mbi = MEMORY_BASIC_INFORMATION{};      // a gap of the region map: free memory
  mbi.BaseAddress = reinterpret_cast<PVOID>(page);
  mbi.RegionSize = reinterpret_cast<ULONG_PTR>(it->BaseAddress) - page;
  mbi.State = MEM_FREE;
  mbi.Protect = PAGE_NOACCESS;
  return true;
}

ULONG_PTR MinidumpReader::PebAddress() const {
  for (ULONG64 teb : tebs_) {
#ifdef _WIN64
    ULONG64 self = 0, peb = 0;  // _NT_TIB64.Self, _TEB64.ProcessEnvironmentBlock
    if (Get(teb + 0x30, &self) && self == teb && Get(teb + 0x60, &peb) && peb) return peb;
#else
    ULONG32 self32 = 0, peb32 = 0;  // _NT_TIB32.Self, _TEB32.ProcessEnvironmentBlock
    if (teb < kAddressLimit && Get(teb + 0x18, &self32) && self32 == teb && Get(teb + 0x30, &peb32) && peb32)
      return peb32;
    ULONG64 self64 = 0;
    if (Get(teb + 0x30, &self64) && self64 == teb) {  // 64-bit TEB of a WoW64 thread (dump written by a 64-bit tool)
      LONG wow_offset = 0;                            // _TEB64.WowTebOffset
      Get(teb + 0x180C, &wow_offset);
      for (ULONG64 teb32 : {teb + static_cast<LONG64>(wow_offset), teb + 0x2000}) {
        if (teb32 != teb && teb32 < kAddressLimit && Get(teb32 + 0x18, &self32) && self32 == teb32 &&
            Get(teb32 + 0x30, &peb32) && peb32)
          return peb32;
      }
    }
#endif
  }
  return 0;
}

}  // namespace process_manipulation
