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

#include "arrow/flight/sql/odbc/odbc_impl/flight_sql_auth_method.h"

#include "arrow/flight/client.h"
#include "arrow/flight/sql/odbc/odbc_impl/bearer_token_middleware.h"
#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"
#include "arrow/flight/sql/odbc/odbc_impl/flight_sql_connection.h"
#include "arrow/flight/sql/odbc/odbc_impl/platform.h"
#include "arrow/flight/sql/odbc/odbc_impl/spnego_token_provider.h"
#include "arrow/result.h"
#include "arrow/status.h"

#include <optional>
#include <utility>

#define BOOST_NO_CXX98_FUNCTION_BASE  // ARROW-17805
#include <boost/algorithm/string.hpp>

namespace arrow::flight::sql::odbc {

using arrow::Result;

namespace {
class NoOpAuthMethod : public FlightSqlAuthMethod {
 public:
  void Authenticate(FlightSqlConnection& connection,
                    FlightCallOptions& call_options) override {
    // Do nothing
  }
};

class NoOpClientAuthHandler : public ClientAuthHandler {
 public:
  NoOpClientAuthHandler() {}

  Status Authenticate(ClientAuthSender* outgoing, ClientAuthReader* incoming) override {
    // The server should ignore this and just accept any Handshake
    // request. Some servers do not allow authentication with no handshakes.
    return outgoing->Write(std::string());
  }

  Status GetToken(std::string* token) override {
    *token = std::string();
    return Status::OK();
  }
};

class UserPasswordAuthMethod : public FlightSqlAuthMethod {
 public:
  UserPasswordAuthMethod(FlightClient& client, std::string user, std::string password)
      : client_(client), user_(std::move(user)), password_(std::move(password)) {}

  void Authenticate(FlightSqlConnection& connection,
                    FlightCallOptions& call_options) override {
    FlightCallOptions auth_call_options;
    const std::optional<Connection::Attribute>& login_timeout =
        connection.GetAttribute(Connection::LOGIN_TIMEOUT);
    if (login_timeout && boost::get<uint32_t>(*login_timeout) > 0) {
      // ODBC's LOGIN_TIMEOUT attribute and FlightCallOptions.timeout use
      // seconds as time unit.
      double timeout_seconds = static_cast<double>(boost::get<uint32_t>(*login_timeout));
      if (timeout_seconds > 0) {
        auth_call_options.timeout = TimeoutDuration{timeout_seconds};
      }
    }

    Result<std::pair<std::string, std::string>> bearer_result =
        client_.AuthenticateBasicToken(auth_call_options, user_, password_);

    if (!bearer_result.ok()) {
      const auto& flight_status =
          FlightStatusDetail::UnwrapStatus(bearer_result.status());
      if (flight_status != nullptr) {
        if (flight_status->code() == FlightStatusCode::Unauthenticated) {
          throw AuthenticationException(
              "Failed to authenticate with user and password: " +
              bearer_result.status().ToString());
        } else if (flight_status->code() == FlightStatusCode::Unavailable) {
          throw CommunicationException(bearer_result.status().message());
        }
      }

      throw DriverException(bearer_result.status().message());
    }

    call_options.headers.push_back(bearer_result.ValueOrDie());
  }

  std::string GetUser() override { return user_; }

 private:
  FlightClient& client_;
  std::string user_;
  std::string password_;
};

class TokenAuthMethod : public FlightSqlAuthMethod {
 private:
  FlightClient& client_;
  std::string token_;  // this is the token the user provides

 public:
  TokenAuthMethod(FlightClient& client, std::string token)
      : client_{client}, token_{std::move(token)} {}

  void Authenticate(FlightSqlConnection& connection,
                    FlightCallOptions& call_options) override {
    // add the token to the headers
    const std::pair<std::string, std::string> token_header("authorization",
                                                           "Bearer " + token_);
    call_options.headers.push_back(token_header);

    const Status status = client_.Authenticate(
        call_options, std::unique_ptr<ClientAuthHandler>(new NoOpClientAuthHandler()));
    if (!status.ok()) {
      const auto& flight_status = FlightStatusDetail::UnwrapStatus(status);
      if (flight_status != nullptr) {
        if (flight_status->code() == FlightStatusCode::Unauthenticated) {
          throw AuthenticationException("Failed to authenticate with token: " + token_ +
                                        " Message: " + status.message());
        } else if (flight_status->code() == FlightStatusCode::Unavailable) {
          throw CommunicationException(status.message());
        }
      }
      throw DriverException(status.message());
    }
  }
};

/// Kerberos: sends "authorization: Negotiate <token>" with a Handshake and uses the
/// bearer token of the reply for the later calls, as HTTP SPNEGO clients do. The
/// token comes from GSSAPI (MIT Kerberos for Windows, libgssapi_krb5) or Windows
/// SSPI; the server must accept it in one round (no mutual authentication).
class KerberosAuthMethod : public FlightSqlAuthMethod {
 public:
  KerberosAuthMethod(FlightClient& client,
                     std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory,
                     std::unique_ptr<SpnegoTokenProvider> provider, std::string service,
                     std::string host)
      : client_(client),
        bearer_factory_(std::move(bearer_factory)),
        provider_(std::move(provider)),
        service_(std::move(service)),
        host_(std::move(host)) {}

  void Authenticate(FlightSqlConnection& connection,
                    FlightCallOptions& call_options) override {
    SpnegoToken token = provider_->Create(service_, host_);
    user_ = token.client_principal;

    FlightCallOptions auth_call_options = call_options;
    const std::optional<Connection::Attribute>& login_timeout =
        connection.GetAttribute(Connection::LOGIN_TIMEOUT);
    if (login_timeout && boost::get<uint32_t>(*login_timeout) > 0) {
      auth_call_options.timeout =
          TimeoutDuration{static_cast<double>(boost::get<uint32_t>(*login_timeout))};
    }
    // The Negotiate header is only for this call: a Kerberos authenticator is
    // accepted once (replay cache), the later calls use the bearer token.
    auth_call_options.headers.emplace_back("authorization",
                                           "Negotiate " + token.base64_token);

    bearer_factory_->Reset();
    const Status status = client_.Authenticate(
        auth_call_options,
        std::unique_ptr<ClientAuthHandler>(new NoOpClientAuthHandler()));
    const std::string who = (user_.empty() ? std::string("Kerberos") : user_) + " (" +
                            token.provider + ", " + service_ + "/" + host_ + ")";
    if (!status.ok()) {
      const auto& flight_status = FlightStatusDetail::UnwrapStatus(status);
      if (flight_status != nullptr) {
        if (flight_status->code() == FlightStatusCode::Unauthenticated) {
          throw AuthenticationException("Kerberos login of " + who +
                                        " rejected by the server: " + status.message());
        } else if (flight_status->code() == FlightStatusCode::Unavailable) {
          throw CommunicationException(status.message());
        }
      }
      throw DriverException(status.message());
    }

    std::optional<std::string> bearer = bearer_factory_->GetAuthorization();
    if (!bearer) {
      throw AuthenticationException("Kerberos login of " + who +
                                    ": the server returned no bearer token");
    }
    call_options.headers.emplace_back("authorization", *bearer);
  }

  std::string GetUser() override { return user_; }

 private:
  FlightClient& client_;
  std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory_;
  std::unique_ptr<SpnegoTokenProvider> provider_;
  std::string service_;
  std::string host_;
  std::string user_;
};

std::string GetProperty(const Connection::ConnPropertyMap& properties,
                        std::string_view key) {
  auto it = properties.find(std::string(key));
  return it == properties.end() ? std::string() : boost::algorithm::trim_copy(it->second);
}
}  // namespace

std::unique_ptr<FlightSqlAuthMethod> FlightSqlAuthMethod::MakeKerberos(
    FlightClient& client, std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory,
    std::unique_ptr<SpnegoTokenProvider> provider, std::string service,
    std::string host) {
  return std::make_unique<KerberosAuthMethod>(client, std::move(bearer_factory),
                                              std::move(provider), std::move(service),
                                              std::move(host));
}

bool FlightSqlAuthMethod::IsKerberos(const Connection::ConnPropertyMap& properties) {
  return boost::algorithm::iequals(
      GetProperty(properties, FlightSqlConnection::AUTH_TYPE), "kerberos");
}

std::unique_ptr<FlightSqlAuthMethod> FlightSqlAuthMethod::FromProperties(
    const std::unique_ptr<FlightClient>& client,
    const Connection::ConnPropertyMap& properties,
    std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory) {
  const std::string auth_type = GetProperty(properties, FlightSqlConnection::AUTH_TYPE);
  if (IsKerberos(properties)) {
    for (auto key : {FlightSqlConnection::USER, FlightSqlConnection::USER_ID,
                     FlightSqlConnection::UID, FlightSqlConnection::PASSWORD,
                     FlightSqlConnection::PWD, FlightSqlConnection::TOKEN,
                     std::string_view("authorization")}) {
      if (properties.find(std::string(key)) != properties.end()) {
        throw DriverException("authType=kerberos cannot be combined with " +
                              std::string(key) +
                              ": the Kerberos ticket is the identity. Remove it from "
                              "the DSN or the connection string");
      }
    }
    if (bearer_factory == nullptr) {
      throw DriverException("Kerberos login needs the bearer token middleware");
    }
    std::string service = GetProperty(properties, FlightSqlConnection::KRB_SERVICE_NAME);
    std::string host = GetProperty(properties, FlightSqlConnection::KRB_HOST_FQDN);
    if (service.empty()) service = "HTTP";
    if (host.empty()) host = GetProperty(properties, FlightSqlConnection::HOST);
    KerberosProvider provider =
        ParseKerberosProvider(GetProperty(properties, FlightSqlConnection::KRB_PROVIDER));
    std::string gssapi_lib =
        GetProperty(properties, FlightSqlConnection::KRB_GSSAPI_LIBRARY);
    return MakeKerberos(*client, std::move(bearer_factory),
                        MakeSpnegoTokenProvider(provider, gssapi_lib), std::move(service),
                        std::move(host));
  }
  if (!auth_type.empty()) {
    throw DriverException("Invalid authType: " + auth_type +
                          " (expected kerberos, or no value for user/password, token "
                          "or no authentication)");
  }

  // Check if should use user-password authentication
  auto it_user = properties.find(FlightSqlConnection::USER);
  if (it_user == properties.end()) {
    // The Microsoft OLE DB to ODBC bridge provider (MSDASQL) will write
    // "User ID" and "Password" properties instead of mapping
    // to ODBC compliant UID/PWD keys.
    it_user = properties.find(FlightSqlConnection::USER_ID);
  }

  auto it_password = properties.find(FlightSqlConnection::PASSWORD);
  auto it_token = properties.find(FlightSqlConnection::TOKEN);

  if (it_user == properties.end() || it_password == properties.end()) {
    // Accept UID/PWD as aliases for User/Password. These are suggested as
    // standard properties in the documentation for SQLDriverConnect.
    it_user = properties.find(FlightSqlConnection::UID);
    it_password = properties.find(FlightSqlConnection::PWD);
  }
  if (it_user != properties.end() || it_password != properties.end()) {
    const std::string& user = it_user != properties.end() ? it_user->second : "";
    const std::string& password =
        it_password != properties.end() ? it_password->second : "";

    return std::unique_ptr<FlightSqlAuthMethod>(
        new UserPasswordAuthMethod(*client, user, password));
  } else if (it_token != properties.end()) {
    const auto& token = it_token->second;
    return std::unique_ptr<FlightSqlAuthMethod>(new TokenAuthMethod(*client, token));
  }

  return std::unique_ptr<FlightSqlAuthMethod>(new NoOpAuthMethod);
}

}  // namespace arrow::flight::sql::odbc
