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

// Tests of the Kerberos login (authType=kerberos) without a KDC: a fake token
// provider and an in-process Flight server that checks the Negotiate header and
// replies with a bearer token, as an SPNEGO-enabled Flight SQL server does.

#include "arrow/flight/sql/odbc/odbc_impl/platform.h"

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arrow/flight/client.h"
#include "arrow/flight/server.h"
#include "arrow/flight/server_auth.h"
#include "arrow/flight/server_middleware.h"
#include "arrow/flight/sql/odbc/odbc_impl/bearer_token_middleware.h"
#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"
#include "arrow/flight/sql/odbc/odbc_impl/flight_sql_auth_method.h"
#include "arrow/flight/sql/odbc/odbc_impl/flight_sql_connection.h"
#include "arrow/flight/sql/odbc/odbc_impl/spnego_token_provider.h"
#include "arrow/testing/gtest_util.h"
#include "gtest/gtest.h"

namespace arrow::flight::sql::odbc {

namespace {

constexpr char kFakeToken[] = "ZmFrZS1zcG5lZ28tdG9rZW4=";
constexpr char kBearer[] = "Bearer issued-by-test-server";

using Headers = std::vector<std::pair<std::string, std::string>>;

std::optional<std::string> FindHeader(const Headers& headers, const std::string& key) {
  for (const auto& [k, v] : headers) {
    if (k == key) return v;
  }
  return std::nullopt;
}

/// Returns a fixed token, or throws like a provider without a ticket.
class FakeTokenProvider : public SpnegoTokenProvider {
 public:
  explicit FakeTokenProvider(bool fail = false) : fail_(fail) {}

  SpnegoToken Create(const std::string& service, const std::string& host) override {
    last_target = service + "/" + host;
    if (fail_) throw AuthenticationException("fake provider: no ticket");
    return SpnegoToken{kFakeToken, "alice@EXAMPLE.COM", "fake"};
  }

  std::string last_target;

 private:
  bool fail_;
};

/// Server side of the login: accepts "Negotiate <kFakeToken>" and answers with
/// kBearer; rejects other credentials. Optionally sends no bearer token.
class NegotiateMiddleware : public ServerMiddleware {
 public:
  explicit NegotiateMiddleware(bool send_bearer) : send_bearer_(send_bearer) {}
  std::string name() const override { return "negotiate"; }
  void SendingHeaders(AddCallHeaders* outgoing_headers) override {
    if (send_bearer_) outgoing_headers->AddHeader("authorization", kBearer);
  }
  void CallCompleted(const Status&) override {}

 private:
  bool send_bearer_;
};

class NegotiateMiddlewareFactory : public ServerMiddlewareFactory {
 public:
  explicit NegotiateMiddlewareFactory(bool send_bearer) : send_bearer_(send_bearer) {}

  Status StartCall(const CallInfo& info, const ServerCallContext& context,
                   std::shared_ptr<ServerMiddleware>* middleware) override {
    std::string authorization;
    auto range = context.incoming_headers().equal_range("authorization");
    for (auto it = range.first; it != range.second; ++it) {
      authorization = std::string(it->second);
    }
    if (authorization == std::string("Negotiate ") + kFakeToken) {
      *middleware = std::make_shared<NegotiateMiddleware>(send_bearer_);
      return Status::OK();
    }
    if (authorization == kBearer) return Status::OK();
    return MakeFlightError(FlightStatusCode::Unauthenticated,
                           "test server: bad credentials");
  }

 private:
  bool send_bearer_;
};

class KerberosLoginTest : public ::testing::Test {
 protected:
  void StartServer(bool send_bearer) {
    ASSERT_OK_AND_ASSIGN(auto location, Location::ForGrpcTcp("localhost", 0));
    FlightServerOptions options(location);
    options.auth_handler = std::make_shared<NoOpAuthHandler>();
    options.middleware.emplace_back(
        "negotiate", std::make_shared<NegotiateMiddlewareFactory>(send_bearer));
    server_ = std::make_unique<FlightServerBase>();
    ASSERT_OK(server_->Init(options));

    bearer_factory_ = std::make_shared<BearerTokenMiddlewareFactory>();
    FlightClientOptions client_options;
    client_options.middleware.push_back(bearer_factory_);
    ASSERT_OK_AND_ASSIGN(auto client_location,
                         Location::ForGrpcTcp("localhost", server_->port()));
    ASSERT_OK_AND_ASSIGN(client_, FlightClient::Connect(client_location, client_options));
  }

  void TearDown() override {
    if (client_) ASSERT_OK(client_->Close());
    if (server_) ASSERT_OK(server_->Shutdown());
  }

  std::unique_ptr<FlightServerBase> server_;
  std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory_;
  std::unique_ptr<FlightClient> client_;
};

std::unique_ptr<FlightClient> UnconnectedClient() {
  // Connect is lazy: nothing listens there and no test makes a call.
  auto location = Location::ForGrpcTcp("localhost", 1).ValueOrDie();
  return FlightClient::Connect(location).ValueOrDie();
}

}  // namespace

TEST(KerberosProviderTest, ParseValues) {
  EXPECT_EQ(KerberosProvider::kAuto, ParseKerberosProvider(""));
  EXPECT_EQ(KerberosProvider::kAuto, ParseKerberosProvider(" Auto "));
  EXPECT_EQ(KerberosProvider::kGssapi, ParseKerberosProvider("mit"));
  EXPECT_EQ(KerberosProvider::kGssapi, ParseKerberosProvider("GSSAPI"));
#ifdef _WIN32
  EXPECT_EQ(KerberosProvider::kSspi, ParseKerberosProvider("sspi"));
#else
  EXPECT_THROW(ParseKerberosProvider("sspi"), DriverException);
#endif
  EXPECT_THROW(ParseKerberosProvider("ntlm"), DriverException);
}

TEST(BearerTokenMiddlewareTest, CapturesBearerOfHandshakeOnly) {
  BearerTokenMiddlewareFactory factory;

  std::unique_ptr<ClientMiddleware> other;
  factory.StartCall(CallInfo{FlightMethod::DoGet}, &other);
  EXPECT_EQ(nullptr, other);

  std::unique_ptr<ClientMiddleware> handshake;
  factory.StartCall(CallInfo{FlightMethod::Handshake}, &handshake);
  ASSERT_NE(nullptr, handshake);

  CallHeaders headers;
  headers.emplace("Authorization", "Basic dXNlcjpwYXNz");
  headers.emplace("x-other", "Bearer not-this-one");
  handshake->ReceivedHeaders(headers);
  EXPECT_FALSE(factory.GetAuthorization().has_value());

  headers.emplace("authorization", "bearer abc");
  handshake->ReceivedHeaders(headers);
  ASSERT_TRUE(factory.GetAuthorization().has_value());
  EXPECT_EQ("bearer abc", *factory.GetAuthorization());

  factory.Reset();
  EXPECT_FALSE(factory.GetAuthorization().has_value());
}

TEST(KerberosPropertiesTest, IsKerberos) {
  EXPECT_TRUE(FlightSqlAuthMethod::IsKerberos(
      {{std::string(FlightSqlConnection::AUTH_TYPE), " Kerberos "}}));
  EXPECT_FALSE(FlightSqlAuthMethod::IsKerberos({}));
  EXPECT_FALSE(
      FlightSqlAuthMethod::IsKerberos({{std::string(FlightSqlConnection::TOKEN), "t"}}));
}

TEST(KerberosPropertiesTest, RejectsCredentialsWithKerberos) {
  auto client = UnconnectedClient();
  auto factory = std::make_shared<BearerTokenMiddlewareFactory>();
  for (auto key :
       {FlightSqlConnection::UID, FlightSqlConnection::PWD, FlightSqlConnection::USER,
        FlightSqlConnection::PASSWORD, FlightSqlConnection::USER_ID,
        FlightSqlConnection::TOKEN, std::string_view("Authorization"),
        std::string_view("aUtHoRiZaTiOn")}) {
    Connection::ConnPropertyMap properties = {
        {std::string(FlightSqlConnection::AUTH_TYPE), "kerberos"},
        {std::string(FlightSqlConnection::HOST), "flight.example.com"},
        {std::string(key), "x"}};
    EXPECT_THROW(FlightSqlAuthMethod::FromProperties(client, properties, factory),
                 DriverException)
        << key;
  }
}

#ifdef _WIN32
TEST(KerberosPropertiesTest, WindowsSelectsLibraryAutomatically) {
  auto client = UnconnectedClient();
  auto factory = std::make_shared<BearerTokenMiddlewareFactory>();
  for (const auto* provider : {"auto", "mit", "gssapi", "sspi"}) {
    SCOPED_TRACE(provider);
    Connection::ConnPropertyMap properties = {
        {"authType", "kerberos"}, {"krbProvider", provider}, {"host", "localhost"}};
    EXPECT_NE(nullptr, FlightSqlAuthMethod::FromProperties(client, properties, factory));

    properties["krbGssapiLibrary"] = R"(C:\Program Files\MIT\Kerberos\bin\gssapi64.dll)";
    try {
      FlightSqlAuthMethod::FromProperties(client, properties, factory);
      FAIL() << "Expected Windows to reject krbGssapiLibrary";
    } catch (const DriverException& error) {
      EXPECT_NE(std::string::npos, error.GetMessageText().find("krbGssapiLibrary"));
    }
  }
}
#else
TEST(KerberosProviderTest, RejectsUntrustedLibrary) {
  for (const auto* path : {"../libgssapi.so", "/tmp/libgssapi.so"}) {
    auto provider = MakeSpnegoTokenProvider(KerberosProvider::kAuto, path);
    try {
      provider->Create("HTTP", "localhost");
      FAIL() << "Unexpectedly accepted " << path;
    } catch (const DriverException& error) {
      // A failure to load a missing library would also throw DriverException.
      EXPECT_NE(std::string::npos, error.GetMessageText().find("krbGssapiLibrary"));
    }
  }
}
#endif

TEST(KerberosPropertiesTest, InvalidValues) {
  auto client = UnconnectedClient();
  auto factory = std::make_shared<BearerTokenMiddlewareFactory>();
  EXPECT_THROW(
      FlightSqlAuthMethod::FromProperties(
          client, {{std::string(FlightSqlConnection::AUTH_TYPE), "ntlm"}}, factory),
      DriverException);
  EXPECT_THROW(FlightSqlAuthMethod::FromProperties(
                   client,
                   {{std::string(FlightSqlConnection::AUTH_TYPE), "kerberos"},
                    {std::string(FlightSqlConnection::KRB_PROVIDER), "ntlm"}},
                   factory),
               DriverException);
  // the connection always passes the middleware for Kerberos; without it: an error
  EXPECT_THROW(
      FlightSqlAuthMethod::FromProperties(
          client, {{std::string(FlightSqlConnection::AUTH_TYPE), "kerberos"}}, nullptr),
      DriverException);
}

TEST(KerberosPropertiesTest, OtherMethodsUnchanged) {
  auto client = UnconnectedClient();
  EXPECT_NE(nullptr, FlightSqlAuthMethod::FromProperties(client, {}));
  EXPECT_NE(nullptr, FlightSqlAuthMethod::FromProperties(
                         client, {{std::string(FlightSqlConnection::TOKEN), "t"}}));
  EXPECT_NE(nullptr, FlightSqlAuthMethod::FromProperties(
                         client, {{std::string(FlightSqlConnection::UID), "u"},
                                  {std::string(FlightSqlConnection::PWD), "p"}}));
}

TEST(KerberosPropertiesTest, NotSentAsHeaders) {
  FlightSqlConnection connection(OdbcVersion::V_3);
  connection.SetClosed(false);
  const Connection::ConnPropertyMap properties = {
      {std::string(FlightSqlConnection::AUTH_TYPE), "kerberos"},
      {std::string(FlightSqlConnection::KRB_SERVICE_NAME), "HTTP"},
      {std::string(FlightSqlConnection::KRB_HOST_FQDN), "flight.example.com"},
      {std::string(FlightSqlConnection::KRB_PROVIDER), "auto"},
      {std::string(FlightSqlConnection::KRB_GSSAPI_LIBRARY), "libgssapi_krb5.so.2"},
  };
  const FlightCallOptions& options = connection.PopulateCallOptions(properties);
  EXPECT_TRUE(options.headers.empty());
  connection.Close();
}

TEST_F(KerberosLoginTest, ReconnectDropsBearerAndCustomHeaders) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*send_bearer=*/true));
  FlightSqlConnection connection(OdbcVersion::V_3);
  const auto& options = connection.PopulateCallOptions({});
  std::vector<std::string_view> missing;
  Connection::ConnPropertyMap properties = {{"host", "localhost"},
                                            {"port", std::to_string(server_->port())},
                                            {"useEncryption", "false"},
                                            {"token", "issued-by-test-server"},
                                            {"x-session", "old"}};
  connection.Connect(properties, missing);
  ASSERT_EQ(kBearer, FindHeader(options.headers, "authorization"));
  connection.Close();
  EXPECT_TRUE(options.headers.empty());

  properties.erase("token");
  properties["x-session"] = "new";
  connection.Connect(properties, missing);
  EXPECT_EQ(1U, options.headers.size());
  EXPECT_EQ("new", FindHeader(options.headers, "x-session"));
  EXPECT_FALSE(FindHeader(options.headers, "authorization").has_value());
  connection.Close();
}

TEST_F(KerberosLoginTest, FailedLoginDoesNotPolluteRetry) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*send_bearer=*/true));
  FlightSqlConnection connection(OdbcVersion::V_3);
  const auto& options = connection.PopulateCallOptions({});
  std::vector<std::string_view> missing;
  Connection::ConnPropertyMap properties = {{"host", "localhost"},
                                            {"port", std::to_string(server_->port())},
                                            {"useEncryption", "false"},
                                            {"token", "rejected"}};
  EXPECT_THROW(connection.Connect(properties, missing), AuthenticationException);
  EXPECT_TRUE(options.headers.empty());
  properties.erase("token");
  connection.Connect(properties, missing);
  EXPECT_TRUE(options.headers.empty());
  connection.Close();
}

TEST_F(KerberosLoginTest, LoginUsesBearerToken) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*send_bearer=*/true));
  auto provider = std::make_unique<FakeTokenProvider>();
  FakeTokenProvider* provider_ptr = provider.get();
  auto method = FlightSqlAuthMethod::MakeKerberos(
      *client_, bearer_factory_, std::move(provider), "HTTP", "flight.example.com");
  FlightSqlConnection connection(OdbcVersion::V_3);
  FlightCallOptions call_options;
  method->Authenticate(connection, call_options);

  EXPECT_EQ("HTTP/flight.example.com", provider_ptr->last_target);
  EXPECT_EQ("alice@EXAMPLE.COM", method->GetUser());
  // the later calls carry the bearer token, never the one-time Negotiate token
  EXPECT_EQ(kBearer, FindHeader(call_options.headers, "authorization"));
  // the test server accepts the bearer token; it implements no RPCs
  auto actions = client_->ListActions(call_options);
  EXPECT_TRUE(actions.status().IsNotImplemented()) << actions.status().ToString();
}

TEST_F(KerberosLoginTest, ServerRejectsToken) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*send_bearer=*/true));

  class WrongTokenProvider : public SpnegoTokenProvider {
   public:
    SpnegoToken Create(const std::string&, const std::string&) override {
      return SpnegoToken{"d3Jvbmc=", "alice@EXAMPLE.COM", "fake"};
    }
  };
  auto method = FlightSqlAuthMethod::MakeKerberos(*client_, bearer_factory_,
                                                  std::make_unique<WrongTokenProvider>(),
                                                  "HTTP", "flight.example.com");
  FlightSqlConnection connection(OdbcVersion::V_3);
  FlightCallOptions call_options;
  EXPECT_THROW(method->Authenticate(connection, call_options), AuthenticationException);
  EXPECT_FALSE(FindHeader(call_options.headers, "authorization").has_value());
}

TEST_F(KerberosLoginTest, NoBearerTokenFromServer) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*send_bearer=*/false));
  auto method = FlightSqlAuthMethod::MakeKerberos(*client_, bearer_factory_,
                                                  std::make_unique<FakeTokenProvider>(),
                                                  "HTTP", "flight.example.com");
  FlightSqlConnection connection(OdbcVersion::V_3);
  FlightCallOptions call_options;
  try {
    method->Authenticate(connection, call_options);
    FAIL() << "expected AuthenticationException";
  } catch (const AuthenticationException& e) {
    EXPECT_NE(std::string::npos, e.GetMessageText().find("no bearer token"))
        << e.GetMessageText();
  }
}

TEST_F(KerberosLoginTest, ProviderErrorStopsLogin) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*send_bearer=*/true));
  auto method = FlightSqlAuthMethod::MakeKerberos(
      *client_, bearer_factory_, std::make_unique<FakeTokenProvider>(/*fail=*/true),
      "HTTP", "flight.example.com");
  FlightSqlConnection connection(OdbcVersion::V_3);
  FlightCallOptions call_options;
  EXPECT_THROW(method->Authenticate(connection, call_options), AuthenticationException);
  EXPECT_TRUE(call_options.headers.empty());
}

}  // namespace arrow::flight::sql::odbc
