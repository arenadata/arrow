<!---
  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing,
  software distributed under the License is distributed on an
  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
  KIND, either express or implied.  See the License for the
  specific language governing permissions and limitations
  under the License.
-->

# Connection Properties on Apache Arrow Flight SQL ODBC Driver

## Setting ODBC Connection Properties

ODBC connection parameters can be set in a connection string or defined in a DSN. On macOS and Linux, DSNs are typically defined in your system's `odbc.ini`. On Windows they are typically configured with the ODBC Data Source Administrator.

The following sample connection string and sample DSN are two equivalent ways to connect to Arrow.

### Sample Connection String
```
driver={Apache Arrow Flight SQL ODBC Driver};host=127.0.0.1;port=12345;uid=sample_user;pwd=sample_password;useEncryption=false;useWideChar=true;
```

### Sample DSN
```
[Apache Arrow Flight SQL]
driver        = Apache Arrow Flight SQL ODBC Driver
host          = 127.0.0.1
port          = 12345
uid           = sample_user
pwd           = sample_password
useEncryption = false
useWideChar   = true
```

### Driver Connection Options
| Option | Description | Default |
|--------|-------------|---------------|
| `driver` | Required: the driver for this ODBC driver. | `Apache Arrow Flight SQL ODBC Driver` |
| `dsn` | Data Source Name used for configuring the connection. | `Apache Arrow Flight SQL` |
| `host` | The IP address or hostname for the server. | `NONE` |
| `port` | The TCP port number the server uses for ODBC connections. | `NONE` |
| `user` | The username for authentication to the server. | `NONE` |
| `user id` | The username for authentication to the server. | `NONE` |
| `uid` | The username for authentication to the server. | `NONE` |
| `password` | The password for authentication to the server. | `NONE` |
| `pwd` | The password for authentication to the server. | `NONE` |
| `token` | The personal access token for authentication to the server. | `NONE` |
| `authType` | `kerberos` for a Kerberos login (see below). Not set: `user`/`password` if given, else `token` if given, else no authentication. | `NONE` |
| `krbServiceName` | Kerberos: service part of the server principal. | `HTTP` |
| `krbHostFQDN` | Kerberos: host part of the server principal; set it when `host` is an IP address or an alias. | value of `host` |
| `krbProvider` | Kerberos implementation: `auto`, `mit` (or `gssapi`), `sspi` (Windows only). | `auto` |
| `krbGssapiLibrary` | Linux and macOS only. Select a supported system GSSAPI library or omit for automatic selection. | `NONE` |
| `useEncryption` | Setting to determine if an SSL-encrypted connection should be used. | `true` |
| `disableCertificateVerification` | Setting to determine if the driver should verify the host certificate against the trust store. | `false` |
| `trustedCerts` | The full path of the .pem file containing certificates for the purpose of verifying the server. | `NONE` |
| `useSystemTrustStore` | Setting to determine whether to use a CA certificate from the system's trust store or from a specified .pem file. | `true` on Windows, `false` on macOS & Linux |
| `stringColumnLength` | Maximum length of a string column. Some apps may require a lower length. | `NONE` |
| `useWideChar` | Setting to determine if wide characters should be used. Important for Unicode applications. | `true` on Windows, `false` on macOS & Linux |
| `chunkBufferCapacity` | Capacity of a chunk buffer. Larger values will improve throughput at the cost of increased memory usage. | 5 |

## Kerberos Authentication

With `authType=kerberos` the driver logs in with a Kerberos ticket instead of a user name and password. It sends an `authorization: Negotiate <token>` header (SPNEGO, as HTTP clients do) with a Flight `Handshake` for the service principal `<krbServiceName>/<krbHostFQDN>` (by default `HTTP/<host>`), and uses the bearer token the server returns in the `authorization` header for the later calls. The server must accept the token in one round, without mutual authentication. `user`, `password`, `user id`, `uid`, `pwd`, `token` and the custom header `Authorization` must not be set.

The ticket comes from:

- `mit` / `gssapi` uses the ticket cache of `kinit`.
  - On Windows, the driver reads `InstallDir` from `HKLM\SOFTWARE\MIT\Kerberos` and loads `bin\gssapi64.dll` from that installation. If the registry entry is missing, it uses `%ProgramFiles%\MIT\Kerberos`. It does not search the working directory or `PATH`.
  - Install MIT Kerberos on a local fixed drive in a directory protected against modification by ordinary users. Before loading GSSAPI, the driver checks the required krb5 DLL and every other DLL in the same `bin` directory, including third-party DLLs. It rejects network paths, reparse points and unsafe permissions. The directory must be readable for enumeration. Remove `krbGssapiLibrary` from Windows Kerberos DSNs and connection strings.
  - On Linux the supported names are `libgssapi_krb5.so.2`, `libgssapi_krb5.so` and `libgssapi.so.3`. On macOS they are `/System/Library/Frameworks/GSS.framework/GSS` and `libgssapi_krb5.dylib`. Other library paths are rejected.
- `sspi` (Windows): the Kerberos tickets of the Windows logon session, e.g. a domain logon. Only the Kerberos package is used, never NTLM.
- `auto` on Windows uses MIT Kerberos when it has a valid ticket. It falls back to SSPI only when MIT Kerberos is absent or its ticket cache is missing, empty or expired. A broken installation, an untrusted DLL, a cache access error or a failed service ticket request stops the login. To require the identity from `kinit`, select `krbProvider=mit`. On Linux and macOS, `auto` uses GSSAPI.

The user reported by `SQL_USER_NAME` is the client principal.

### Sample Connection String (Kerberos)
```
driver={Apache Arrow Flight SQL ODBC Driver};host=flight.example.com;port=32010;authType=kerberos;
```

### Sample DSN (Kerberos)
```
[Apache Arrow Flight SQL Kerberos]
driver        = Apache Arrow Flight SQL ODBC Driver
host          = flight.example.com
port          = 32010
authType      = kerberos
krbProvider   = mit
```

In the Windows DSN dialog, choose the authentication type "Kerberos Authentication" (it sets `authType=kerberos`; user, password and token are then not used); `krbServiceName`, `krbHostFQDN` and `krbProvider` are set as advanced properties.
