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

#pragma once

#include <optional>
#include <string>

#include "arrow/flight/sql/odbc/odbc_impl/platform.h"

namespace arrow::flight::sql::odbc::win {

/// No value means that the MIT installer did not register a directory.
/// The driver passes HKLM. Tests can pass an isolated key.
std::optional<std::wstring> GetMitKerberosInstallDir(HKEY machine);

/// Empty only when neither a registration nor a default DLL exists.
std::wstring GetMitKerberosDllPath(HKEY machine);

/// Path to the required krb5 dependency beside the GSSAPI DLL.
std::wstring GetKrb5DllPath(const std::wstring& gssapi);

/// Validate an object's owner and grants for the specified write permissions.
bool HasTrustedPermissions(PSID owner, PACL acl, DWORD writes);

/// Require a local, protected DLL and directory chain before calling LoadLibraryExW.
bool IsTrustedLibraryPath(const std::wstring& path, std::string* error);

/// Check the required krb5 library and all DLLs in the loader's local search directory.
bool CheckMitLibraries(const std::wstring& gssapi, std::string* error,
                       bool (*check)(const std::wstring&, std::string*));

}  // namespace arrow::flight::sql::odbc::win
