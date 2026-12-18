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
#include <mutex>
#include <optional>
#include <string>

#include "arrow/flight/client_middleware.h"

namespace arrow::flight::sql::odbc {

/// \brief Captures the "authorization: Bearer <token>" header a server sends in
///        reply to a Handshake.
///
/// FlightClient::Authenticate does not expose the response headers, so logins that
/// send their own credentials header (Kerberos) read the bearer token from here.
/// Only Handshake calls are watched.
class BearerTokenMiddlewareFactory : public ClientMiddlewareFactory {
 public:
  void StartCall(const CallInfo& info,
                 std::unique_ptr<ClientMiddleware>* middleware) override;

  /// \brief Forgets the last captured header.
  void Reset();

  /// \brief The last captured header value ("Bearer <token>"), if any.
  std::optional<std::string> GetAuthorization() const;

  /// \brief Called by the middleware with each received authorization value.
  void Offer(const std::string& value);

 private:
  mutable std::mutex mutex_;
  std::optional<std::string> authorization_;
};

}  // namespace arrow::flight::sql::odbc
