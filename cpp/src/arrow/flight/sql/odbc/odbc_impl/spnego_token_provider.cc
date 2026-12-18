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

#include "arrow/flight/sql/odbc/odbc_impl/spnego_token_provider.h"

#include <string>
#include <utility>

#define BOOST_NO_CXX98_FUNCTION_BASE  // ARROW-17805
#include <boost/algorithm/string.hpp>

#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"

namespace arrow::flight::sql::odbc {

namespace {

/// GSSAPI when its ticket cache has credentials, else (or if that fails) SSPI on
/// Windows. On other platforms GSSAPI only, so that its error says what is missing.
class AutoTokenProvider : public SpnegoTokenProvider {
 public:
  explicit AutoTokenProvider(std::string gssapi_lib)
      : gssapi_lib_(std::move(gssapi_lib)) {}

  SpnegoToken Create(const std::string& service, const std::string& host) override {
#ifdef _WIN32
    std::string mit_error =
        "MIT Kerberos for Windows: not installed or no valid ticket (run kinit)";
    if (GssapiHasCredentials(gssapi_lib_)) {
      try {
        return MakeGssapiTokenProvider(gssapi_lib_)->Create(service, host);
      } catch (const DriverException& e) {
        mit_error = e.GetMessageText();
      }
    }
    try {
      return MakeSspiTokenProvider()->Create(service, host);
    } catch (const DriverException& e) {
      throw AuthenticationException("No Kerberos login. " + mit_error + ". " +
                                    e.GetMessageText());
    }
#else
    return MakeGssapiTokenProvider(gssapi_lib_)->Create(service, host);
#endif
  }

 private:
  std::string gssapi_lib_;
};

}  // namespace

KerberosProvider ParseKerberosProvider(const std::string& value) {
  std::string v = boost::algorithm::to_lower_copy(boost::algorithm::trim_copy(value));
  if (v.empty() || v == "auto") return KerberosProvider::kAuto;
  if (v == "mit" || v == "gssapi") return KerberosProvider::kGssapi;
  if (v == "sspi") {
#ifdef _WIN32
    return KerberosProvider::kSspi;
#else
    throw DriverException("krbProvider=sspi is only available on Windows");
#endif
  }
  throw DriverException("Invalid krbProvider: " + value +
                        " (expected auto, mit, gssapi or sspi)");
}

std::unique_ptr<SpnegoTokenProvider> MakeSpnegoTokenProvider(
    KerberosProvider provider, const std::string& gssapi_lib) {
  switch (provider) {
    case KerberosProvider::kGssapi:
      return MakeGssapiTokenProvider(gssapi_lib);
#ifdef _WIN32
    case KerberosProvider::kSspi:
      return MakeSspiTokenProvider();
#endif
    default:
      return std::make_unique<AutoTokenProvider>(gssapi_lib);
  }
}

}  // namespace arrow::flight::sql::odbc
