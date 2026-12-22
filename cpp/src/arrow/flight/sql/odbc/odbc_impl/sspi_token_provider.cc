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

// Kerberos tokens through Windows SSPI: the tickets of the Windows logon session
// (a domain logon, or "runas /netonly" with a realm configured by ksetup). The
// Kerberos package is used rather than Negotiate, so that SSPI never falls back to
// NTLM, which a Kerberos-only server cannot accept.

#include "arrow/flight/sql/odbc/odbc_impl/spnego_token_provider.h"

#include "arrow/flight/sql/odbc/odbc_impl/platform.h"

#ifndef SECURITY_WIN32
#  define SECURITY_WIN32
#endif
#include <security.h>

#include <cstdio>
#include <string>

#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"
#include "arrow/util/base64.h"

namespace arrow::flight::sql::odbc {

namespace {

std::wstring Widen(const std::string& s) {
  if (s.empty()) return std::wstring();
  int n =
      MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring w(n, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
  return w;
}

std::string Narrow(const wchar_t* w) {
  if (w == nullptr || *w == L'\0') return std::string();
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  std::string s(n, '\0');
  WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
  s.resize(n > 0 ? n - 1 : 0);  // drop the terminating NUL
  return s;
}

/// "0x80090311: No authority could be contacted for authentication."
std::string StatusText(SECURITY_STATUS status) {
  char code[16];
  std::snprintf(code, sizeof(code), "0x%08lX", static_cast<DWORD>(status));
  wchar_t* message = nullptr;
  DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER |
                               FORMAT_MESSAGE_IGNORE_INSERTS,
                           nullptr, static_cast<DWORD>(status), 0,
                           reinterpret_cast<LPWSTR>(&message), 0, nullptr);
  std::string text = code;
  if (n > 0 && message != nullptr) {
    std::string m = Narrow(message);
    while (!m.empty() && (m.back() == '\n' || m.back() == '\r' || m.back() == ' ')) {
      m.pop_back();
    }
    text += ": " + m;
  }
  if (message != nullptr) LocalFree(message);
  return text;
}

class SspiTokenProvider : public SpnegoTokenProvider {
 public:
  SpnegoToken Create(const std::string& service, const std::string& host) override {
    CredHandle cred;
    TimeStamp expiry;
    wchar_t package[] = L"Kerberos";
    SECURITY_STATUS status =
        AcquireCredentialsHandleW(nullptr, package, SECPKG_CRED_OUTBOUND, nullptr,
                                  nullptr, nullptr, nullptr, &cred, &expiry);
    if (status != SEC_E_OK) {
      throw AuthenticationException("Kerberos (SSPI): no credentials: " +
                                    StatusText(status));
    }

    std::string principal;
    SecPkgCredentials_NamesW names{};
    if (QueryCredentialsAttributesW(&cred, SECPKG_CRED_ATTR_NAMES, &names) == SEC_E_OK) {
      principal = Narrow(names.sUserName);
      FreeContextBuffer(names.sUserName);
    }

    std::wstring spn = Widen(service + "/" + host);
    CtxtHandle ctx;
    SecBuffer out_buf{0, SECBUFFER_TOKEN, nullptr};
    SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out_buf};
    ULONG attrs = 0;
    // No ISC_REQ_MUTUAL_AUTH: the server sends no reply token.
    status = InitializeSecurityContextW(
        &cred, nullptr, spn.data(), ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION, 0,
        SECURITY_NATIVE_DREP, nullptr, 0, &ctx, &out_desc, &attrs, &expiry);
    bool have_ctx = status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED;
    std::string token;
    if (have_ctx && out_buf.cbBuffer > 0 && out_buf.pvBuffer != nullptr) {
      token = util::base64_encode(
          std::string_view(static_cast<const char*>(out_buf.pvBuffer), out_buf.cbBuffer));
    }
    if (out_buf.pvBuffer != nullptr) FreeContextBuffer(out_buf.pvBuffer);
    if (have_ctx) DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);

    if (!have_ctx) {
      throw AuthenticationException("Kerberos (SSPI): no ticket for " + service + "/" +
                                    host + (principal.empty() ? "" : " as " + principal) +
                                    ": " + StatusText(status));
    }
    if (token.empty()) {
      throw AuthenticationException("Kerberos (SSPI): empty token for " + service + "/" +
                                    host);
    }
    return SpnegoToken{token, principal, "sspi"};
  }
};

}  // namespace

std::unique_ptr<SpnegoTokenProvider> MakeSspiTokenProvider() {
  return std::make_unique<SspiTokenProvider>();
}

}  // namespace arrow::flight::sql::odbc
