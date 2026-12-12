[![Integration Tests](https://github.com/c2FmZQ/integration-tests/actions/workflows/integration-tests.yml/badge.svg)](https://github.com/c2FmZQ/integration-tests/actions/workflows/integration-tests.yml)

# Integration Tests

This repository contains integration tests for a system composed of `tlsproxy`, `photos`, and `sshterm` services. The tests are orchestrated using `docker compose`.

## Architecture

The following diagram shows the architecture of the integration test environment:

```mermaid
graph TD
    subgraph "Docker Compose"
        subgraph "Client"
            A[devtests]
            B["headless-shell (chrome)"];
        end
        P((tlsproxy));
        subgraph "External Services"
            S1[acme-server];
            S2["doh-server<br>cloudflare API"];
            S3[mock-oidc-server];
            S4[mock-ssh-server];
            S5[echo-server];
        end
        subgraph "Backends"
            B1[photos-backend];
            B2[c2fmzq.org];
            B3["sshterm-server<br>(sshterm, jump host)"];
            B4[mock-backend];
            B5[pki]
        end
    end

    A -->|DevTools Protocol| B;
    B -->|HTTPS| P;
    A -->|HTTPS| P;
    A -->|DoH| S2;
    P -->|"ACME"| S1;
    P -->|"Rest API"| S2;
    P -->|"OpenID Connect"| S3;
    S4 -->|"HTTPS (Get SSH CA cert)"| P;
    S2 -->|ACME| S1;
    P -->|TLSPASSTHROUGH Backend| B1;
    B1 -->|ACME| S1;
    P -->|static content| B2;
    P -->|"HTTP/2 Backend"| B3;
    B3 -->|"SSH (jump host)"| S4;
    P -->|"WebSocket Proxy (TCP)"| S5;
    B3 -->|"WebSocket Proxy (TCP)"| S5;
    P -->|HTTPS Backend| B4;
    B4 -->|"HTTPS (Get JWKS)"| P
    P -->|Local Backend| B5;

    style S1 fill:#eee,stroke:#333,stroke-width:2px
    style S2 fill:#eee,stroke:#333,stroke-width:2px
    style S3 fill:#eee,stroke:#333,stroke-width:2px
    style S4 fill:#eee,stroke:#333,stroke-width:2px
    style S5 fill:#eee,stroke:#333,stroke-width:2px
    style A fill:#f9f,stroke:#333,stroke-width:2px
    style B fill:#ccf,stroke:#333,stroke-width:2px
    style P fill:#cfc,stroke:#333,stroke-width:2px
    style B1 fill:#ffc,stroke:#333,stroke-width:2px
    style B2 fill:#ffc,stroke:#333,stroke-width:2px
    style B3 fill:#ffc,stroke:#333,stroke-width:2px
    style B4 fill:#ffc,stroke:#333,stroke-width:2px
    style B5 fill:#ffc,stroke:#333,stroke-width:2px
```

The services are:

*   **`devtests`**: The main test container that runs the integration tests written in Go. It also contains `tlsproxy`'s CLI tools, `ssh-cert` and `wssclient`, built with the same build tags as `tlsproxy`.
*   **`headless-shell`**: A headless Chrome browser used to perform UI tests.
*   **`tlsproxy`**: A TLS proxy that provides HTTPS termination, OIDC authentication, and routing to the backend services. On `ssh.example.com`, it also runs a local OIDC server that issues access tokens to `ssh-cert` and `wssclient` with OAuth 2.0 Device Authorization.
*   **`acme-server`**: An ACME server (`github.com/c2FmZQ/acme/acme-server`) for testing certificate issuance.
*   **`doh / cloudflare`**: A mock DNS-over-HTTPS server and cloudflare API server for ECH integration.
*   **`mock-oidc-server`**: A mock OIDC server for testing authentication.
*   **`mock-ssh-server`**: A mock SSH server for testing `sshterm`, reached through the `sshterm-server` jump host. It accepts certificates from both of TLSPROXY's SSH CAs: one with an ECDSA key, and a post-quantum one with an `mldsa44-ed25519` key.
*   **`echo-server`**: A TCP echo server, reached through the WebSocket endpoints of `tlsproxy` (`/echo`) and `sshterm-server` (`/_ws/echo`).
*   **`photos-backend`**: The backend for the photos application.
*   **`c2fmzq.org`**: The c2fmzq.org website, served as static content.
*   **`sshterm-server`**: Serves `sshterm`, a web-based SSH terminal, behind `tlsproxy`, and runs the built-in SSH jump host. The tests write the jump host's `authorized_keys` file, in `jump-host/`, with the rules that they need. `sshterm-server` reads it again on every connection.
*   **`mock-backend`**: A mock backend running TLSPROXY's example backend. It verifies the ID tokens that TLSPROXY generates, signed with `ES384`.

## Tests

The integration test suite includes the following tests:

*   **Photos**: Creates a new user account in the photos application, logs in, and uploads a JPG image.
*   **SSO**: Verifies the Single Sign-On (SSO) flow with the mock OIDC server, and the `ES384` signature of the ID token that TLSPROXY generates for `mock-backend`.
*   **SSHTerm**: Navigates to the `sshterm` page, generates a new SSH key, obtains a certificate from an SSH Certificate Authority, and connects to the mock SSH server through the `sshterm-server` jump host.
*   **SSHTermJumpHostDenied**: Checks that the jump host rejects a user who isn't in the `ssh-users` group.
*   **SSHTermJumpHostPermitOpen**: Checks that the jump host only connects to the destinations that its `authorized_keys` file permits.
*   **SSHCert**: Gets SSH certificates from each SSH CA for four keys (Ed25519, ECDSA, `mldsa44-ed25519`, and ML-DSA-65) with `ssh-cert`, approving its device authorization request in the browser, and checks them. A second run doesn't need the browser.
*   **WSSClient**: Connects to the mock SSH server through the `sshterm-server` jump host, with `wssclient` as the transport of the connection to the jump host, like an SSH `ProxyCommand`, and a certificate from `ssh-cert`. It uses each `-protocols` setting: HTTP/1.1, HTTP/2, HTTP/3, and the defaults. Only the first connection needs the browser, with `-cache-token`.
*   **WSSClientPostQuantum**: Like WSSClient, with `mldsa44-ed25519` and ML-DSA-65 keys, and certificates from the post-quantum SSH CA. It also checks the `EdDSA` signature of the access token from TLSPROXY's local OIDC server.
*   **WSSClientScopes**: Checks that the WebSocket endpoints reject `wssclient` without an access token, and with an access token without the `sshterm-wss` scope.
*   **WebSocket**: Sends 1 MiB through each WebSocket endpoint to `echo-server` and back, with HTTP/1.1, HTTP/2 (RFC 8441), and HTTP/3 (RFC 9220), using an SSO session cookie, and checks that the endpoints reject connections without it.
*   **PKI**: Navigates to the PKI endpoints, generates a key and a X.509 certificate, and uses them for client authentication: an ECDSA key and an ML-DSA-44 key from the ECDSA CA, and an ML-DSA-65 key from the post-quantum CA, which has an ML-DSA-65 key.

## Prerequisites

To run the tests, you need to have Docker installed and configured to run without `sudo`. You can add your user to the `docker` group with the following command:

```bash
sudo usermod -aG docker ${USER}
```

After running this command, you will need to log out and log back in for the changes to take effect.

## Running the tests

To run the tests, execute the following command:

```bash
./run-integration-tests.sh
```

This script will:

1.  Clone the required git repositories for `acme`, `tlsproxy`, `photos`, and `sshterm`.
2.  Build the necessary Docker images.
3.  Run the integration tests using `docker compose`.

`tlsproxy` is built with the `http2legacy` build tag by default, like its releases (e.g. `v0.29.0+http2legacy`). To use other tags, or none, set `TLSPROXY_BUILD_TAGS`:

```bash
TLSPROXY_BUILD_TAGS= ./run-integration-tests.sh
```

The GitHub workflow runs the tests both with and without the `http2legacy` tag.
