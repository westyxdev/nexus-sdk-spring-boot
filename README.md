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
4.1; every release is tested on JDK 17, 21 and 25. Latest release: **v0.19.2** - see the
[version history](https://docs.westyx.dev/sdks/spring-boot/version-history).

## Install

The artifacts are published to Maven Central:

```xml
<dependency>
  <groupId>dev.westyx.nexus</groupId>
  <artifactId>nexus-spring-boot-starter</artifactId>
  <version>0.19.2</version>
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
