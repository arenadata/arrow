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

#include <sddl.h>
#include <shlobj.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"
#include "arrow/flight/sql/odbc/odbc_impl/spnego_token_provider.h"
#include "gtest/gtest.h"

namespace arrow::flight::sql::odbc::win {
namespace {

#ifdef _WIN64
constexpr wchar_t kDll[] = L"bin\\gssapi64.dll";
#else
constexpr wchar_t kDll[] = L"bin\\gssapi32.dll";
#endif

class FakeSspiProvider final : public SpnegoTokenProvider {
 public:
  SpnegoToken Create(const std::string&, const std::string&) override {
    return {"sspi-token", "windows-user", "sspi"};
  }
};

TEST(MitKerberosTest, AutoFallsBackOnlyWhenMitIsUnavailable) {
  auto sspi = []() -> std::unique_ptr<SpnegoTokenProvider> {
    return std::make_unique<FakeSspiProvider>();
  };
  AutoTokenProvider available(
      [](const std::string&, const std::string&) -> std::optional<SpnegoToken> {
        return SpnegoToken{"mit-token", "mit-user", "gssapi"};
      },
      sspi);
  EXPECT_EQ("mit-user", available.Create("HTTP", "localhost").client_principal);

  AutoTokenProvider missing(
      [](const std::string&, const std::string&) -> std::optional<SpnegoToken> {
        return std::nullopt;
      },
      sspi);
  EXPECT_EQ("windows-user", missing.Create("HTTP", "localhost").client_principal);

  AutoTokenProvider failed(
      [](const std::string&, const std::string&) -> std::optional<SpnegoToken> {
        throw AuthenticationException("Service ticket request failed");
      },
      sspi);
  EXPECT_THROW(failed.Create("HTTP", "localhost"), AuthenticationException);
}

// Use a disposable key as a registry root. Never change the actual MIT installation.
TEST(MitKerberosTest, InstallDir) {
  wchar_t pf[MAX_PATH];
  ASSERT_EQ(S_OK, SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr,
                                   SHGFP_TYPE_CURRENT, pf));
  const auto name = L"Software\\ArrowKfwTest-" + std::to_wstring(GetCurrentProcessId());
  HKEY root = nullptr;
  DWORD disposition = 0;
  ASSERT_EQ(ERROR_SUCCESS, RegCreateKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, nullptr,
                                           REG_OPTION_VOLATILE, KEY_ALL_ACCESS, nullptr,
                                           &root, &disposition));
  if (disposition != REG_CREATED_NEW_KEY) {
    RegCloseKey(root);
    FAIL() << "Test key already exists";
  }
  EXPECT_FALSE(GetMitKerberosInstallDir(root).has_value());
  auto expected = std::wstring(pf) + L"\\MIT\\Kerberos\\" + kDll;
  if (GetFileAttributesW(expected.c_str()) == INVALID_FILE_ATTRIBUTES) {
    auto code = GetLastError();
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) expected.clear();
  }
  EXPECT_EQ(expected, GetMitKerberosDllPath(root));

  HKEY key = nullptr;
  EXPECT_EQ(ERROR_SUCCESS,
            RegCreateKeyExW(root, L"SOFTWARE\\MIT\\Kerberos", 0, nullptr,
                            REG_OPTION_VOLATILE, KEY_SET_VALUE, nullptr, &key, nullptr));
  if (key) {
    for (const std::wstring dir : {L"D:\\Custom MIT", L"D:\\Custom MIT\\"}) {
      EXPECT_EQ(ERROR_SUCCESS,
                RegSetValueExW(key, L"InstallDir", 0, REG_SZ,
                               reinterpret_cast<const BYTE*>(dir.c_str()),
                               static_cast<DWORD>((dir.size() + 1) * sizeof(wchar_t))));
      EXPECT_EQ(std::wstring(L"D:\\Custom MIT"), GetMitKerberosInstallDir(root));
      EXPECT_EQ(std::wstring(L"D:\\Custom MIT\\") + kDll, GetMitKerberosDllPath(root));
    }
    const DWORD wrong_type = 42;
    EXPECT_EQ(ERROR_SUCCESS, RegSetValueExW(key, L"InstallDir", 0, REG_DWORD,
                                            reinterpret_cast<const BYTE*>(&wrong_type),
                                            sizeof(wrong_type)));
    EXPECT_THROW(GetMitKerberosDllPath(root), DriverException);
    RegCloseKey(key);
  }
  RegCloseKey(root);
  EXPECT_EQ(ERROR_SUCCESS, RegDeleteTreeW(HKEY_CURRENT_USER, name.c_str()));
}

TEST(MitKerberosTest, RejectsInvalidPaths) {
  for (const auto* path :
       {L"", L"gssapi64.dll", L"C:bin\\gssapi64.dll", L"\\\\server\\share\\gssapi64.dll",
        L"C:\\bin\\..\\gssapi64.dll", L"C:\\bin\\gssapi64.dll:stream"}) {
    std::string reason;
    EXPECT_FALSE(IsTrustedLibraryPath(path, &reason));
    EXPECT_FALSE(reason.empty());
  }
}

TEST(MitKerberosTest, ChecksDependenciesBeforeLoading) {
  namespace fs = std::filesystem;
  const auto dir = fs::temp_directory_path() /
                   (L"ArrowKfwTest-" + std::to_wstring(GetCurrentProcessId()));
  ASSERT_TRUE(fs::create_directory(dir));
  struct Cleanup {
    fs::path path;
    ~Cleanup() {
      std::error_code ec;
      fs::remove_all(path, ec);
    }
  } cleanup{dir};

  const auto gssapi = (dir / fs::path(kDll).filename()).wstring();
#ifdef _WIN64
  const auto krb5 = dir / L"krb5_64.dll";
#else
  const auto krb5 = dir / L"krb5_32.dll";
#endif
  ASSERT_EQ(krb5.wstring(), GetKrb5DllPath(gssapi));
  const auto check = [](const std::wstring& path, std::string* error) {
    if (!fs::is_regular_file(path)) {
      *error = "missing";
      return false;
    }
    if (fs::path(path).filename() == L"other.DLL") {
      *error = "unsafe permissions";
      return false;
    }
    return true;
  };
  std::string error;
  ASSERT_TRUE(std::ofstream(fs::path(gssapi)).good());
  EXPECT_FALSE(CheckMitLibraries(gssapi, &error, check));
  EXPECT_EQ("missing", error);
  ASSERT_TRUE(std::ofstream(krb5).good());
  EXPECT_TRUE(CheckMitLibraries(gssapi, &error, check));
  ASSERT_TRUE(std::ofstream(dir / L"other.DLL").good());
  EXPECT_FALSE(CheckMitLibraries(gssapi, &error, check));
  EXPECT_NE(std::string::npos, error.find("unsafe permissions"));
}

TEST(MitKerberosTest, DirectoryPermissions) {
  const auto check = [](const wchar_t* sddl, bool trusted) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    ASSERT_TRUE(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, &descriptor, nullptr));
    std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    PSID owner = nullptr;
    PACL acl = nullptr;
    BOOL present, defaulted;
    ASSERT_TRUE(GetSecurityDescriptorOwner(descriptor, &owner, &defaulted));
    ASSERT_TRUE(GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted));
    EXPECT_EQ(trusted,
              HasTrustedPermissions(owner, acl, FILE_ADD_FILE | WRITE_DAC | DELETE));
  };
  check(L"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)", true);
  check(L"O:SYD:(A;;FA;;;BU)", false);
  check(L"O:BUD:(A;;FR;;;BU)", false);
}

}  // namespace
}  // namespace arrow::flight::sql::odbc::win
