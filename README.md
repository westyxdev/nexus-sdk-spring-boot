# nexus-spring-boot-starter

Official Spring Boot SDK for the [Westyx Nexus](https://westyx.dev) secrets, configs, and feature
flags platform. Reads are served from an in-memory cache, so `getConfig` / `getFlag` / `getSecret`
answer without a network call; a background refresh and a live stream keep the cache current within
milliseconds of a change. The auto-configuration builds a ready `NexusClient` bean from two
properties.

**Documentation: [docs.westyx.dev/sdks/spring-boot](https://docs.westyx.dev/sdks/spring-boot)** -
start with [Installation](https://docs.westyx.dev/sdks/spring-boot/installation).

## Artifacts

| Artifact | For |
|---|---|
| `dev.westyx.nexus:nexus-spring-boot-starter` | `NexusClient`, the auto-configuration, Workload Identity Federation |
| `dev.westyx.nexus:nexus-openfeature-spring-boot` | The OpenFeature provider (`dev.westyx.nexus.openfeature.NexusProvider`) |

The two release together and share one version number. Java 17 or newer; Spring Boot 3.5, 4.0 and
4.1; every release is tested on JDK 17, 21 and 25. Latest release: **v0.20.1** - see the
[version history](https://docs.westyx.dev/sdks/spring-boot/version-history).

## Install

The artifacts are published to Maven Central:

```xml
<dependency>
  <groupId>dev.westyx.nexus</groupId>
  <artifactId>nexus-spring-boot-starter</artifactId>
  <version>0.20.1</version>
</dependency>
```

## Quick start

```yaml
nexus:
  base-url: https://blue-ocean-a5rx7.westyx.dev
  api-key:  wxs_...
```

```java
@Service
public class CheckoutService {

    private final NexusClient nexus;

    public CheckoutService(NexusClient nexus) {
        this.nexus = nexus;
    }

    public boolean newCheckoutEnabled() {
        return nexus.getFlag("checkout.v2", false);
    }
}
```

The bean performs the first sync at startup and starts the live stream; it is closed with the
application context, which also removes the file-type secrets on disk.

## Closed-network proxy and custom Root CA

For self-hosted deployments behind `wxnet-sidecar` or an internal Root CA, configure the Nexus
API/SSE client via `application.properties` / `application.yml`, `NexusConfig.Builder`, or
environment variables (`nexus.*` takes precedence per field):

| Property | Env var | Default | Notes |
|---|---|---|---|
| `nexus.closed-network` | `WESTYX_CLOSED_NETWORK` | `false` | Nullable boolean; routes Nexus HTTPS traffic via `http://127.0.0.1:<port>` |
| `nexus.proxy-port` | `WESTYX_PROXY_PORT` | `24790` | Validated in `1..65535` even when proxy mode is disabled |
| `nexus.proxy-url` | `WESTYX_PROXY_URL` | unset | `http://` only, no userinfo/query/fragment/path; implicitly enables proxy mode |
| `nexus.ca-cert-file` | `WESTYX_CA_CERT` | unset | PEM bundle augmenting default JVM roots (usable with or without proxy) |
| `nexus.ssl-bundle` | - | unset | Trust-only Spring Boot SSL bundle name augmenting default JVM roots (cannot combine with `ca-cert-file` / `WESTYX_CA_CERT`; any key store on the bundle is ignored with a warning) |

Proxy mode requires an `https://` endpoint and rejects userinfo credentials (redacting them in
errors and `toString()`). Proxy and custom Root CA settings apply exclusively to Nexus API/SSE
clients and never to WIF cloud metadata or Entra token fetchers. Supplying a pre-built
`httpClient` or `streamHttpClient` alongside an active resolved proxy, `caCertFile`, or
`sslBundle` fails closed at startup.

## Building from source

```sh
mvn verify                                    # compile, test, SpotBugs
mvn install -DskipTests && mvn -f openfeature/pom.xml verify
```

## Publishing

A pushed semver tag builds both artifacts, takes their version from the tag, signs them with GPG,
and publishes them to Maven Central. Committing to `main` releases nothing.

## License

MIT
