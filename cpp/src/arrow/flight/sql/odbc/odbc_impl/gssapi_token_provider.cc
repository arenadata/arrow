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

// Kerberos tokens through GSSAPI, with the library loaded at run time: no GSSAPI
// headers or libraries are needed to build the driver, and a machine without
// Kerberos can still load the driver. On Windows this is MIT Kerberos for Windows
// (gssapi64.dll), which uses the ticket cache of its own kinit rather than the
// Windows logon session; on Linux libgssapi_krb5 (MIT) or Heimdal; on macOS the
// system GSS framework.

#include "arrow/flight/sql/odbc/odbc_impl/spnego_token_provider.h"

#include "arrow/flight/sql/odbc/odbc_impl/platform.h"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <type_traits>
#include <vector>

#ifndef _WIN32
#  include <dlfcn.h>
#endif

#include "arrow/flight/sql/odbc/odbc_impl/exceptions.h"
#include "arrow/util/base64.h"

namespace arrow::flight::sql::odbc {

namespace {

// The few GSSAPI C bindings (RFC 2744) the driver needs. The structures must match
// the library's: MIT Kerberos for Windows uses the default packing and __stdcall
// (the same as the default on x64); Apple's GSS framework packs them to 2 bytes.
#ifdef _WIN32
#  define ODBC_GSS_CALLCONV __stdcall
#else
#  define ODBC_GSS_CALLCONV
#endif

#ifdef __APPLE__
#  pragma pack(push, 2)
#endif
using OM_uint32 = uint32_t;

struct GssOidDesc {
  OM_uint32 length;
  void* elements;
};

struct GssBufferDesc {
  size_t length;
  void* value;
};
#ifdef __APPLE__
#  pragma pack(pop)
#endif

using GssName = void*;
using GssCtx = void*;
using GssCred = void*;

constexpr int kGssCode = 1;   // GSS_C_GSS_CODE
constexpr int kMechCode = 2;  // GSS_C_MECH_CODE

inline bool GssError(OM_uint32 major) { return (major & 0xffff0000u) != 0; }

// 1.2.840.113554.1.2.1.4: GSS_C_NT_HOSTBASED_SERVICE ("service@host")
unsigned char kNtHostbasedBytes[] = {0x2a, 0x86, 0x48, 0x86, 0xf7,
                                     0x12, 0x01, 0x02, 0x01, 0x04};
GssOidDesc kNtHostbased = {sizeof(kNtHostbasedBytes), kNtHostbasedBytes};

// 1.3.6.1.5.5.2: SPNEGO
unsigned char kSpnegoBytes[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x02};
GssOidDesc kSpnego = {sizeof(kSpnegoBytes), kSpnegoBytes};

using ImportNameFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssBufferDesc*,
                                                   GssOidDesc*, GssName*);
using InitSecContextFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssCred, GssCtx*,
                                                       GssName, GssOidDesc*, OM_uint32,
                                                       OM_uint32, void*, GssBufferDesc*,
                                                       GssOidDesc**, GssBufferDesc*,
                                                       OM_uint32*, OM_uint32*);
using InquireCredFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssCred, GssName*,
                                                    OM_uint32*, int*, void**);
using DisplayNameFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssName, GssBufferDesc*,
                                                    GssOidDesc**);
using DisplayStatusFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, OM_uint32, int,
                                                      GssOidDesc*, OM_uint32*,
                                                      GssBufferDesc*);
using ReleaseBufferFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssBufferDesc*);
using ReleaseNameFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssName*);
using DeleteSecContextFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssCtx*,
                                                         GssBufferDesc*);
using ReleaseCredFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, GssCred*);
// gss_krb5_import_cred(minor, ccache, keytab_principal, keytab, cred)
using ImportCredFn = OM_uint32(ODBC_GSS_CALLCONV*)(OM_uint32*, void*, void*, void*,
                                                   GssCred*);

// The few krb5 functions used to open the default credential cache (MIT Kerberos
// for Windows only, see InitiatorCred).
using Krb5InitContextFn = int32_t(ODBC_GSS_CALLCONV*)(void**);
using Krb5FreeContextFn = void(ODBC_GSS_CALLCONV*)(void*);
using Krb5CcDefaultNameFn = const char*(ODBC_GSS_CALLCONV*)(void*);
using Krb5CcResolveFn = int32_t(ODBC_GSS_CALLCONV*)(void*, const char*, void**);
using Krb5CcGetPrincipalFn = int32_t(ODBC_GSS_CALLCONV*)(void*, void*, void**);
using Krb5FreePrincipalFn = void(ODBC_GSS_CALLCONV*)(void*, void*);
using Krb5CcCloseFn = int32_t(ODBC_GSS_CALLCONV*)(void*, void*);

/// The loaded GSSAPI library. Never unloaded: contexts may still refer to it, and
/// unloading Kerberos libraries is not safe in general.
struct GssapiLibrary {
  std::string path;
  ImportNameFn import_name = nullptr;
  InitSecContextFn init_sec_context = nullptr;
  InquireCredFn inquire_cred = nullptr;
  DisplayNameFn display_name = nullptr;
  DisplayStatusFn display_status = nullptr;
  ReleaseBufferFn release_buffer = nullptr;
  ReleaseNameFn release_name = nullptr;
  DeleteSecContextFn delete_sec_context = nullptr;
  ReleaseCredFn release_cred = nullptr;

  // Set only for MIT Kerberos for Windows (krb5_64.dll next to gssapi64.dll).
  ImportCredFn import_cred = nullptr;
  Krb5InitContextFn krb5_init_context = nullptr;
  Krb5FreeContextFn krb5_free_context = nullptr;
  Krb5CcDefaultNameFn krb5_cc_default_name = nullptr;
  Krb5CcResolveFn krb5_cc_resolve = nullptr;
  Krb5CcGetPrincipalFn krb5_cc_get_principal = nullptr;
  Krb5FreePrincipalFn krb5_free_principal = nullptr;
  Krb5CcCloseFn krb5_cc_close = nullptr;

  bool HasKrb5() const {
    return import_cred && krb5_init_context && krb5_free_context &&
           krb5_cc_default_name && krb5_cc_resolve && krb5_cc_get_principal &&
           krb5_free_principal && krb5_cc_close;
  }

  /// The text of a GSSAPI status: the GSS message, then the mechanism's.
  std::string StatusText(OM_uint32 major, OM_uint32 minor) const {
    std::string text;
    auto append = [&](OM_uint32 status, int type) {
      OM_uint32 msg_ctx = 0;
      do {
        OM_uint32 min = 0;
        GssBufferDesc buf{0, nullptr};
        if (GssError(display_status(&min, status, type, nullptr, &msg_ctx, &buf))) {
          break;
        }
        if (buf.length > 0) {
          if (!text.empty()) text += ": ";
          text.append(static_cast<const char*>(buf.value), buf.length);
        }
        release_buffer(&min, &buf);
      } while (msg_ctx != 0);
    };
    append(major, kGssCode);
    if (minor != 0) append(minor, kMechCode);
    return text.empty() ? "GSSAPI error " + std::to_string(major) : text;
  }

  /// The principal of initiator credentials, or "" if there is none.
  /// \param lifetime set to the remaining lifetime in seconds (0 if none).
  std::string CredPrincipal(GssCred cred, OM_uint32* lifetime) const {
    OM_uint32 minor = 0;
    GssName name = nullptr;
    OM_uint32 life = 0;
    std::string principal;
    if (!GssError(inquire_cred(&minor, cred, &name, &life, nullptr, nullptr)) &&
        name != nullptr) {
      GssBufferDesc buf{0, nullptr};
      if (!GssError(display_name(&minor, name, &buf, nullptr))) {
        principal.assign(static_cast<const char*>(buf.value), buf.length);
        release_buffer(&minor, &buf);
      }
    }
    if (name != nullptr) release_name(&minor, &name);
    if (lifetime != nullptr) *lifetime = principal.empty() ? 0 : life;
    return principal;
  }
};

/// Initiator credentials for one login.
///
/// With MIT Kerberos for Windows they are imported from the default credential
/// cache, opened through krb5: GSSAPI's default credentials go through
/// krb5int_cc_default, which in Kerberos for Windows opens the "Get Ticket" dialog
/// when the cache has no ticket (with a fixed principal), and a driver must not
/// open windows (it may run without a desktop). Elsewhere: the default credentials.
class InitiatorCred {
 public:
  explicit InitiatorCred(const GssapiLibrary& gss) : gss_(gss) {
    if (!gss.HasKrb5()) return;
    if (gss.krb5_init_context(&ctx_) != 0) {
      ctx_ = nullptr;
      error_ = "cannot initialize the Kerberos library";
      return;
    }
    const char* name = gss.krb5_cc_default_name(ctx_);
    ccache_name_ = name != nullptr ? name : "";
    if (name == nullptr || gss.krb5_cc_resolve(ctx_, name, &ccache_) != 0) {
      ccache_ = nullptr;
      error_ = "cannot open the credential cache " + ccache_name_;
      return;
    }
    void* principal = nullptr;
    if (gss.krb5_cc_get_principal(ctx_, ccache_, &principal) != 0) {
      error_ = "no ticket in " + ccache_name_ + " (run kinit)";
      return;
    }
    gss.krb5_free_principal(ctx_, principal);
    OM_uint32 minor = 0;
    OM_uint32 major = gss.import_cred(&minor, ccache_, nullptr, nullptr, &cred_);
    if (GssError(major)) {
      cred_ = nullptr;
      error_ = "cannot use " + ccache_name_ + ": " + gss.StatusText(major, minor);
    }
  }

  ~InitiatorCred() {
    OM_uint32 minor = 0;
    if (cred_ != nullptr) gss_.release_cred(&minor, &cred_);
    if (ccache_ != nullptr) gss_.krb5_cc_close(ctx_, ccache_);
    if (ctx_ != nullptr) gss_.krb5_free_context(ctx_);
  }

  InitiatorCred(const InitiatorCred&) = delete;
  InitiatorCred& operator=(const InitiatorCred&) = delete;

  bool ok() const { return error_.empty(); }
  const std::string& error() const { return error_; }
  /// GSS_C_NO_CREDENTIAL (the default ones) unless imported from the cache.
  GssCred handle() const { return cred_; }

 private:
  const GssapiLibrary& gss_;
  void* ctx_ = nullptr;
  void* ccache_ = nullptr;
  GssCred cred_ = nullptr;
  std::string ccache_name_;
  std::string error_;
};

std::vector<std::string> DefaultLibraryPaths() {
#ifdef _WIN32
#  ifdef _WIN64
  const char* dll = "gssapi64.dll";
#  else
  const char* dll = "gssapi32.dll";
#  endif
  std::vector<std::string> paths;
  // The MIT Kerberos for Windows installer puts the DLLs into
  // %ProgramFiles%\MIT\Kerberos\bin (for the process's bitness) and adds that
  // directory to PATH.
  wchar_t pf[MAX_PATH];
  DWORD n = GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
  if (n > 0 && n < MAX_PATH) {
    int len = WideCharToMultiByte(CP_UTF8, 0, pf, static_cast<int>(n), nullptr, 0,
                                  nullptr, nullptr);
    std::string dir(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, pf, static_cast<int>(n), dir.data(), len, nullptr,
                        nullptr);
    paths.push_back(dir + "\\MIT\\Kerberos\\bin\\" + dll);
  }
  paths.push_back(dll);
  return paths;
#elif defined(__APPLE__)
  return {"/System/Library/Frameworks/GSS.framework/GSS", "libgssapi_krb5.dylib"};
#else
  return {"libgssapi_krb5.so.2", "libgssapi_krb5.so", "libgssapi.so.3"};
#endif
}

#ifdef _WIN32
std::wstring Widen(const std::string& s) {
  if (s.empty()) return std::wstring();
  int n =
      MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring w(n, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
  return w;
}

void* OpenLibrary(const std::string& path) {
  std::wstring wpath = Widen(path);
  // With a full path, load the library's dependencies (krb5_64.dll, ...) from its
  // own directory.
  bool full_path =
      path.find('\\') != std::string::npos || path.find('/') != std::string::npos;
  HMODULE h = full_path
                  ? LoadLibraryExW(wpath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH)
                  : LoadLibraryW(wpath.c_str());
  return reinterpret_cast<void*>(h);
}

void* Symbol(void* lib, const char* name) {
  return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(lib), name));
}
#else
void* OpenLibrary(const std::string& path) {
  return dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
}

void* Symbol(void* lib, const char* name) { return dlsym(lib, name); }
#endif

/// Loads a GSSAPI library and resolves the functions; nullptr with *error set if
/// it cannot be loaded or lacks a function.
std::shared_ptr<GssapiLibrary> LoadLibraryAt(const std::string& path,
                                             std::string* error) {
  void* lib = OpenLibrary(path);
  if (lib == nullptr) {
    *error = "cannot load " + path;
    return nullptr;
  }
  auto gss = std::make_shared<GssapiLibrary>();
  gss->path = path;
  bool ok = true;
  auto resolve = [&](auto* fn, const char* name) {
    *fn = reinterpret_cast<std::remove_pointer_t<decltype(fn)>>(Symbol(lib, name));
    if (*fn == nullptr && ok) {
      ok = false;
      *error = path + " has no function " + name;
    }
  };
  resolve(&gss->import_name, "gss_import_name");
  resolve(&gss->init_sec_context, "gss_init_sec_context");
  resolve(&gss->inquire_cred, "gss_inquire_cred");
  resolve(&gss->display_name, "gss_display_name");
  resolve(&gss->display_status, "gss_display_status");
  resolve(&gss->release_buffer, "gss_release_buffer");
  resolve(&gss->release_name, "gss_release_name");
  resolve(&gss->delete_sec_context, "gss_delete_sec_context");
  resolve(&gss->release_cred, "gss_release_cred");
#ifdef _WIN32
  // MIT Kerberos for Windows: krb5_64.dll is loaded as a dependency of gssapi64.dll.
  // Optional: without it the default GSSAPI credentials are used.
#  ifdef _WIN64
  HMODULE krb5 = GetModuleHandleW(L"krb5_64.dll");
#  else
  HMODULE krb5 = GetModuleHandleW(L"krb5_32.dll");
#  endif
  if (ok && krb5 != nullptr) {
    auto optional = [&](auto* fn, void* from, const char* name) {
      *fn = reinterpret_cast<std::remove_pointer_t<decltype(fn)>>(Symbol(from, name));
    };
    optional(&gss->import_cred, lib, "gss_krb5_import_cred");
    optional(&gss->krb5_init_context, krb5, "krb5_init_context");
    optional(&gss->krb5_free_context, krb5, "krb5_free_context");
    optional(&gss->krb5_cc_default_name, krb5, "krb5_cc_default_name");
    optional(&gss->krb5_cc_resolve, krb5, "krb5_cc_resolve");
    optional(&gss->krb5_cc_get_principal, krb5, "krb5_cc_get_principal");
    optional(&gss->krb5_free_principal, krb5, "krb5_free_principal");
    optional(&gss->krb5_cc_close, krb5, "krb5_cc_close");
  }
#endif
  return ok ? gss : nullptr;
}

/// The library for a configured path ("" for the default ones), loaded once per
/// process.
std::shared_ptr<GssapiLibrary> GetLibrary(const std::string& configured,
                                          std::string* error) {
  static std::mutex mutex;
  static std::map<std::string, std::shared_ptr<GssapiLibrary>> loaded;
  std::lock_guard<std::mutex> lock(mutex);
  auto it = loaded.find(configured);
  if (it != loaded.end()) return it->second;

  std::vector<std::string> paths =
      configured.empty() ? DefaultLibraryPaths() : std::vector<std::string>{configured};
  std::string errors;
  for (const auto& path : paths) {
    std::string err;
    auto gss = LoadLibraryAt(path, &err);
    if (gss != nullptr) {
      loaded[configured] = gss;
      return gss;
    }
    if (!errors.empty()) errors += "; ";
    errors += err;
  }
  *error = errors;
  return nullptr;
}

class GssapiTokenProvider : public SpnegoTokenProvider {
 public:
  explicit GssapiTokenProvider(std::string gssapi_lib)
      : gssapi_lib_(std::move(gssapi_lib)) {}

  SpnegoToken Create(const std::string& service, const std::string& host) override {
    std::string error;
    std::shared_ptr<GssapiLibrary> gss = GetLibrary(gssapi_lib_, &error);
    if (gss == nullptr) {
      throw AuthenticationException(
          "Kerberos (GSSAPI): " + error +
#ifdef _WIN32
          ". Install MIT Kerberos for Windows, or set krbProvider=sspi" +
#endif
          "");
    }

    InitiatorCred cred(*gss);
    if (!cred.ok()) {
      throw AuthenticationException("Kerberos (GSSAPI, " + gss->path +
                                    "): " + cred.error());
    }

    const std::string target = service + "@" + host;
    OM_uint32 minor = 0;
    GssBufferDesc name_buf{target.size(), const_cast<char*>(target.data())};
    GssName name = nullptr;
    OM_uint32 major = gss->import_name(&minor, &name_buf, &kNtHostbased, &name);
    if (GssError(major)) {
      throw AuthenticationException("Kerberos (GSSAPI): invalid service name " + target +
                                    ": " + gss->StatusText(major, minor));
    }

    GssCtx ctx = nullptr;
    GssBufferDesc out{0, nullptr};
    // No mutual authentication and no delegation: the server sends no reply token,
    // so only the first token is used (SPNEGO then returns CONTINUE_NEEDED).
    major = gss->init_sec_context(&minor, cred.handle(), &ctx, name, &kSpnego, 0, 0,
                                  nullptr, nullptr, nullptr, &out, nullptr, nullptr);
    std::string status = GssError(major) ? gss->StatusText(major, minor) : "";
    std::string token;
    if (!GssError(major) && out.length > 0) {
      token = util::base64_encode(
          std::string_view(static_cast<const char*>(out.value), out.length));
    }
    OM_uint32 ignored = 0;
    if (out.value != nullptr) gss->release_buffer(&ignored, &out);
    if (ctx != nullptr) gss->delete_sec_context(&ignored, &ctx, nullptr);
    gss->release_name(&ignored, &name);

    if (!status.empty()) {
      throw AuthenticationException(
          "Kerberos (GSSAPI, " + gss->path + "): no ticket for " + service + "/" + host +
          ": " + status + ". Check that kinit was run and the service principal exists");
    }
    if (token.empty()) {
      throw AuthenticationException("Kerberos (GSSAPI): empty token for " + service +
                                    "/" + host);
    }
    return SpnegoToken{token, gss->CredPrincipal(cred.handle(), nullptr), "gssapi"};
  }

 private:
  std::string gssapi_lib_;
};

}  // namespace

std::unique_ptr<SpnegoTokenProvider> MakeGssapiTokenProvider(
    const std::string& gssapi_lib) {
  return std::make_unique<GssapiTokenProvider>(gssapi_lib);
}

bool GssapiHasCredentials(const std::string& gssapi_lib) {
  try {
    std::string error;
    std::shared_ptr<GssapiLibrary> gss = GetLibrary(gssapi_lib, &error);
    if (gss == nullptr) return false;
    InitiatorCred cred(*gss);
    if (!cred.ok()) return false;
    OM_uint32 lifetime = 0;
    return !gss->CredPrincipal(cred.handle(), &lifetime).empty() && lifetime > 0;
  } catch (...) {
    return false;
  }
}

}  // namespace arrow::flight::sql::odbc
