// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

#include "arrow/flight/sql/odbc/odbc_impl/win_kerberos.h"

#include <aclapi.h>
#include <shlobj.h>

#include <algorithm>
#include <memory>
#include <string>

#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"

namespace arrow::flight::sql::odbc::win {
namespace {

bool IsTrustedPrincipal(PSID sid) {
  if (!sid || !IsValidSid(sid)) return false;
  if (IsWellKnownSid(sid, WinLocalSystemSid) ||
      IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) {
    return true;
  }
  // TrustedInstaller owns protected system directories such as Program Files.
  alignas(DWORD) static BYTE installer[SECURITY_MAX_SID_SIZE];
  static const bool found = [] {
    wchar_t domain[256];
    DWORD size = sizeof(installer), length = 256;
    SID_NAME_USE use;
    return LookupAccountNameW(nullptr, L"NT SERVICE\\TrustedInstaller", installer, &size,
                              domain, &length, &use) != FALSE;
  }();
  return found && EqualSid(sid, installer);
}

bool IsProtected(const std::wstring& path, DWORD writes, std::string* error,
                 bool directory = true) {
  DWORD attrs = GetFileAttributesW(path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    *error = "cannot read file attributes (Windows error " +
             std::to_string(GetLastError()) + ")";
    return false;
  }
  if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
    *error = "reparse point in installation path";
    return false;
  }
  if (((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory) {
    *error = directory ? "expected a directory" : "expected a DLL file";
    return false;
  }
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  PACL acl = nullptr;
  PSID owner = nullptr;
  DWORD status =
      GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT,
                            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                            &owner, nullptr, &acl, nullptr, &descriptor);
  if (status != ERROR_SUCCESS) {
    *error =
        "cannot read security descriptor (Windows error " + std::to_string(status) + ")";
    return false;
  }
  std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
  if (!HasTrustedPermissions(owner, acl, writes)) {
    *error = "untrusted owner or write permissions";
    return false;
  }
  return true;
}

}  // namespace

bool HasTrustedPermissions(PSID owner, PACL acl, DWORD writes) {
  if (!IsTrustedPrincipal(owner) || !acl) return false;

  // Conservatively reject grants to other principals even if a deny ACE exists.
  for (DWORD i = 0; i < acl->AceCount; ++i) {
    void* entry = nullptr;
    if (!GetAce(acl, i, &entry)) return false;
    auto* header = static_cast<ACE_HEADER*>(entry);
    if ((header->AceFlags & INHERIT_ONLY_ACE) ||
        header->AceType == ACCESS_DENIED_ACE_TYPE) {
      continue;
    }
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
    if ((ace->Mask & writes) && !IsTrustedPrincipal(&ace->SidStart)) return false;
  }
  return true;
}

std::optional<std::wstring> GetMitKerberosInstallDir(HKEY machine) {
  wchar_t dir[MAX_PATH] = {};
  DWORD bytes = sizeof(dir);
  const LSTATUS status = RegGetValueW(machine, L"SOFTWARE\\MIT\\Kerberos", L"InstallDir",
                                      RRF_RT_REG_SZ | RRF_NOEXPAND, nullptr, dir, &bytes);
  if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
    return std::nullopt;
  }
  if (status != ERROR_SUCCESS) {
    throw DriverException("Cannot read MIT Kerberos InstallDir (Windows error " +
                          std::to_string(status) + ")");
  }
  std::wstring root(dir);
  std::replace(root.begin(), root.end(), L'/', L'\\');
  if (root.size() < 3 || root[2] != L'\\' ||
      (root.size() + 1) * sizeof(wchar_t) != bytes) {
    throw DriverException("Invalid MIT Kerberos InstallDir");
  }
  if (root.back() == L'\\') root.pop_back();
  return root;
}

std::wstring GetMitKerberosDllPath(HKEY machine) {
  auto root = GetMitKerberosInstallDir(machine);
  const bool registered = root.has_value();
  if (!registered) {
    wchar_t pf[MAX_PATH];
    if (SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, SHGFP_TYPE_CURRENT, pf) !=
        S_OK) {
      throw DriverException("Cannot locate Program Files for MIT Kerberos");
    }
    root = std::wstring(pf) + L"\\MIT\\Kerberos";
  }
#ifdef _WIN64
  auto path = *root + L"\\bin\\gssapi64.dll";
#else
  auto path = *root + L"\\bin\\gssapi32.dll";
#endif
  // A stale registration or an inaccessible DLL must not select another identity.
  if (!registered && GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
    DWORD code = GetLastError();
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return {};
  }
  return path;
}

bool IsTrustedLibraryPath(const std::wstring& path, std::string* error) {
  // Reject UNC, device paths, drive-relative names and alternate data streams.
  if (path.size() < 4 || path.size() >= MAX_PATH ||
      !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
      path.compare(1, 2, L":\\") != 0 ||
      path.find_first_of(L":/", 2) != std::wstring::npos ||
      GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED) {
    *error = "expected an absolute path on a fixed local drive";
    return false;
  }
  constexpr DWORD replace =
      GENERIC_WRITE | GENERIC_ALL | DELETE | WRITE_DAC | WRITE_OWNER;
  constexpr DWORD modify = replace | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                           FILE_WRITE_ATTRIBUTES;
  // Ancestors must not allow replacing the next component. The bin directory
  // must also prevent adding DLLs that the loader could resolve as dependencies.
  if (!IsProtected(path.substr(0, 3), replace | FILE_DELETE_CHILD, error)) {
    *error += " on drive root";
    return false;
  }
  const auto last = path.rfind(L'\\');
  for (size_t start = 3; start < path.size();) {
    const auto end = path.find(L'\\', start);
    const auto part = path.substr(start, end - start);
    if (part.empty() || part.back() == L'.' || part.back() == L' ') {
      *error = "invalid path component";
      return false;
    }
    if (end == std::wstring::npos) {
      return IsProtected(path, modify, error, /*directory=*/false);
    }
    if (!IsProtected(path.substr(0, end),
                     (end == last ? modify : replace) | FILE_DELETE_CHILD, error)) {
      *error += end == last ? " on bin directory" : " on parent directory";
      return false;
    }
    start = end + 1;
  }
  return false;
}

std::wstring GetKrb5DllPath(const std::wstring& gssapi) {
#ifdef _WIN64
  constexpr auto name = L"krb5_64.dll";
#else
  constexpr auto name = L"krb5_32.dll";
#endif
  const auto separator = gssapi.rfind(L'\\');
  if (separator == std::wstring::npos) return {};
  return gssapi.substr(0, separator + 1) + name;
}

bool CheckMitLibraries(const std::wstring& gssapi, std::string* error,
                       bool (*check)(const std::wstring&, std::string*)) {
  if (!check(gssapi, error)) return false;
  const auto krb5 = GetKrb5DllPath(gssapi);
  if (!check(krb5, error)) return false;

  // LoadLibraryExW can execute dependency initializers before it returns.
  // Cover version-specific dependencies without maintaining a list of imports.
  const auto bin = gssapi.substr(0, gssapi.rfind(L'\\') + 1);
  WIN32_FIND_DATAW entry;
  HANDLE search = FindFirstFileW((bin + L"*.dll").c_str(), &entry);
  if (search == INVALID_HANDLE_VALUE) {
    const auto code = GetLastError();
    *error = "cannot list MIT DLLs (Windows error " + std::to_string(code) + ")";
    return false;
  }
  std::unique_ptr<void, decltype(&FindClose)> guard(search, FindClose);
  do {
    const auto path = bin + entry.cFileName;
    if (path == gssapi || path == krb5) continue;
    if (!check(path, error)) return false;
  } while (FindNextFileW(search, &entry));
  const auto code = GetLastError();
  if (code != ERROR_NO_MORE_FILES) {
    *error =
        "cannot finish listing MIT DLLs (Windows error " + std::to_string(code) + ")";
    return false;
  }
  return true;
}

}  // namespace arrow::flight::sql::odbc::win
