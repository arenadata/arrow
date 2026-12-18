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

#include "arrow/flight/sql/odbc/odbc_impl/bearer_token_middleware.h"

#include <string>
#include <string_view>

#define BOOST_NO_CXX98_FUNCTION_BASE  // ARROW-17805
#include <boost/algorithm/string.hpp>

namespace arrow::flight::sql::odbc {

namespace {

constexpr std::string_view kAuthorization = "authorization";
constexpr std::string_view kBearerPrefix = "bearer ";

class BearerTokenMiddleware : public ClientMiddleware {
 public:
  explicit BearerTokenMiddleware(BearerTokenMiddlewareFactory* factory)
      : factory_(factory) {}

  void SendingHeaders(AddCallHeaders*) override {}

  void ReceivedHeaders(const CallHeaders& incoming_headers) override {
    for (const auto& [key, value] : incoming_headers) {
      if (!boost::algorithm::iequals(key, kAuthorization)) continue;
      if (value.size() > kBearerPrefix.size() &&
          boost::algorithm::istarts_with(value, kBearerPrefix)) {
        factory_->Offer(std::string(value));
      }
    }
  }

  void CallCompleted(const Status&) override {}

 private:
  BearerTokenMiddlewareFactory* factory_;
};

}  // namespace

void BearerTokenMiddlewareFactory::StartCall(
    const CallInfo& info, std::unique_ptr<ClientMiddleware>* middleware) {
  if (info.method == FlightMethod::Handshake) {
    *middleware = std::make_unique<BearerTokenMiddleware>(this);
  }
}

void BearerTokenMiddlewareFactory::Reset() {
  std::lock_guard<std::mutex> lock(mutex_);
  authorization_.reset();
}

std::optional<std::string> BearerTokenMiddlewareFactory::GetAuthorization() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return authorization_;
}

void BearerTokenMiddlewareFactory::Offer(const std::string& value) {
  std::lock_guard<std::mutex> lock(mutex_);
  authorization_ = value;
}

}  // namespace arrow::flight::sql::odbc
