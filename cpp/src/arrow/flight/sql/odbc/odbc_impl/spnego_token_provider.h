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

#include <memory>
#include <optional>
#include <string>

namespace arrow::flight::sql::odbc {

/// \brief The initial token of a Kerberos login, ready for an
///        "authorization: Negotiate <token>" header.
struct SpnegoToken {
  /// The token, base64 encoded.
  std::string base64_token;
  /// The client principal, e.g. "user@REALM"; empty if it could not be determined.
  std::string client_principal;
  /// The provider that made the token: "gssapi" or "sspi".
  std::string provider;
};

/// \brief Creates the initial Kerberos token for a service.
///
/// Only one round is made: the server is expected to accept the token without a
/// reply (no mutual authentication), as HTTP SPNEGO servers do.
class SpnegoTokenProvider {
 public:
  virtual ~SpnegoTokenProvider() = default;

  /// \brief Creates a token for the service principal service/host.
  /// \param service the service name, e.g. "HTTP".
  /// \param host    the fully qualified host name of the server.
  /// \throws AuthenticationException if no token could be created.
  virtual SpnegoToken Create(const std::string& service, const std::string& host) = 0;
};

/// \brief Kerberos implementation to use.
enum class KerberosProvider {
  /// GSSAPI when it has credentials (on Windows: MIT Kerberos for Windows with a
  /// ticket from kinit), else SSPI on Windows.
  kAuto,
  /// GSSAPI, loaded at run time (MIT Kerberos for Windows gssapi64.dll on Windows,
  /// libgssapi_krb5 on Linux, the GSS framework on macOS).
  kGssapi,
  /// Windows SSPI (Kerberos package; the Windows logon session's tickets).
  kSspi,
};

/// \brief Parses the krbProvider property: "auto" (or empty), "mit", "gssapi", "sspi".
/// \throws DriverException for other values.
KerberosProvider ParseKerberosProvider(const std::string& value);

/// \brief Creates a token provider.
/// \param provider    the implementation to use.
/// \param gssapi_lib  system GSSAPI library on Unix. Must be empty on Windows.
std::unique_ptr<SpnegoTokenProvider> MakeSpnegoTokenProvider(
    KerberosProvider provider, const std::string& gssapi_lib);

/// \brief GSSAPI provider (also used by the kAuto provider).
std::unique_ptr<SpnegoTokenProvider> MakeGssapiTokenProvider(
    const std::string& gssapi_lib = {});

#ifdef _WIN32
/// Empty only when MIT Kerberos is absent or has no valid ticket. Configuration,
/// credential access and service ticket errors must stop automatic selection.
std::optional<SpnegoToken> TryCreateMitToken(const std::string& service,
                                             const std::string& host);

/// \brief SSPI provider (Windows only).
std::unique_ptr<SpnegoTokenProvider> MakeSspiTokenProvider();

/// Keep the two providers injectable so fallback can be tested without a KDC.
class AutoTokenProvider final : public SpnegoTokenProvider {
 public:
  AutoTokenProvider(decltype(&TryCreateMitToken) try_mit = TryCreateMitToken,
                    decltype(&MakeSspiTokenProvider) make_sspi = MakeSspiTokenProvider)
      : try_mit_(try_mit), make_sspi_(make_sspi) {}

  SpnegoToken Create(const std::string& service, const std::string& host) override;

 private:
  decltype(&TryCreateMitToken) try_mit_;
  decltype(&MakeSspiTokenProvider) make_sspi_;
};
#endif

}  // namespace arrow::flight::sql::odbc
