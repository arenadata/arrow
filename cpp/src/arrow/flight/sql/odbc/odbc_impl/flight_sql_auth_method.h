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

#include <map>
#include <memory>
#include <string>
#include "arrow/flight/client.h"
#include "arrow/flight/sql/odbc/odbc_impl/flight_sql_connection.h"
#include "arrow/flight/sql/odbc/odbc_impl/spi/connection.h"

namespace arrow::flight::sql::odbc {

class BearerTokenMiddlewareFactory;
class SpnegoTokenProvider;

class FlightSqlAuthMethod {
 public:
  virtual ~FlightSqlAuthMethod() = default;

  virtual void Authenticate(FlightSqlConnection& connection,
                            FlightCallOptions& call_options) = 0;

  virtual std::string GetUser() { return std::string(); }

  /// \brief Selects the authentication method for the connection properties.
  /// \param client the Flight client used for authentication.
  /// \param properties the connection properties that determine how to authenticate.
  /// \param bearer_factory the client's bearer token middleware; required for
  ///        authType=kerberos (see IsKerberos), unused otherwise.
  static std::unique_ptr<FlightSqlAuthMethod> FromProperties(
      const std::unique_ptr<FlightClient>& client,
      const Connection::ConnPropertyMap& properties,
      std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory = nullptr);

  /// \brief Whether the properties select a Kerberos login (authType=kerberos).
  static bool IsKerberos(const Connection::ConnPropertyMap& properties);

  /// \brief The Kerberos login with a given token provider for service/host.
  /// \note FromProperties uses it for authType=kerberos; visible for testing.
  static std::unique_ptr<FlightSqlAuthMethod> MakeKerberos(
      FlightClient& client, std::shared_ptr<BearerTokenMiddlewareFactory> bearer_factory,
      std::unique_ptr<SpnegoTokenProvider> provider, std::string service,
      std::string host);

 protected:
  FlightSqlAuthMethod() = default;
};

}  // namespace arrow::flight::sql::odbc
