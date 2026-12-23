# nekobridge

Standalone loopback HTTP `CONNECT` proxy for letting a TLS 1.2 browser talk to a TLS 1.3-only site you control.

```text
TLS 1.2 browser  -->  nekobridge (127.0.0.1)  -- TLS 1.3 -->  your site
```

It only accepts connections for one configured `host:port`, requires a server cert/key trusted by the browser for that hostname, and never generates certs on the fly (so it won't MITM arbitrary sites).

## Usage

```sh
./nekobridge \
  --site portal.example.test:443 \
  --cert portal-chain.pem \
  --key portal.key \
  --port 38810
```

- Point the browser's HTTPS proxy to `127.0.0.1:38810` for that site.
- `--cert`: leaf + intermediate PEM chain; `--key`: unencrypted PEM private key (use a dedicated cert, not your production server key).
- `--ca <pem>`: custom upstream CA bundle (upstream always requires verified TLS 1.3).
- `--via <port>`: chain upstream through an unauthenticated local HTTP `CONNECT` proxy.

## Build & test

Requires mbedTLS 3.6.8 with threading and TLS 1.2/1.3 client + server support:

```sh
make TLS=mbedtls bridge
make TLS=mbedtls bridge-test
```

Android build:

```sh
NEKOCORE_ANDROID_BRIDGE=1 NEKOCORE_ANDROID_API=19 \
  scripts/build-android.sh "$ANDROID_NDK_HOME" x86 out/x86
```
