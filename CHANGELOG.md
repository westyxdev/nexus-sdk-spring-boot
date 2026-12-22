# Changelog

## [Unreleased]

### Added

- **Closed-network HTTP/1.1 `CONNECT` proxy and custom Root CA support (`wxnet`):** added nullable `closedNetwork` (`WESTYX_CLOSED_NETWORK`), `proxyPort` (`WESTYX_PROXY_PORT`, default `24790`), `proxyUrl` (`WESTYX_PROXY_URL`), and `caCertFile` (`WESTYX_CA_CERT`) on `NexusConfig` and `NexusProperties`, plus optional `nexus.ssl-bundle` bridged through Spring Boot `SslBundles` (augmenting default JVM roots via a composite `X509ExtendedTrustManager` preserving full HTTPS hostname verification). Uses lazy DNS resolution (`InetSocketAddress.createUnresolved`), requires `https://` endpoints in proxy mode, rejects and redacts proxy URL userinfo, enforces ADR 0010 per-field precedence, fails closed when combining `ssl-bundle` with `caCertFile`/`WESTYX_CA_CERT`, and keeps WIF cloud metadata and Entra token clients isolated.

### Changed

- **Upgrade note (custom `HttpClient` injection):** `westyx dev run` injects `WESTYX_CLOSED_NETWORK=true`. Applications that supply a pre-built `httpClient` or `streamHttpClient` alongside an active resolved proxy, `caCertFile`, or `sslBundle` now fail closed at startup with `NexusConfigException`.

## [0.20.1] - 2026-12-06

### Fixed

- **WIF `auto` detection order:** check `$AWS_WEB_IDENTITY_TOKEN_FILE` and `$AZURE_FEDERATED_TOKEN_FILE` before `/var/run/secrets/kubernetes.io/serviceaccount/token`, so EKS IRSA and AKS Workload Identity pods using `provider=auto` select `aws` or `azure` (including Entra ID `client_assertion` exchange when `audience` is `api://<client-id>`) instead of the mounted Kubernetes ServiceAccount token.

### Changed

- **Upgrade note (`provider=auto` on EKS IRSA / AKS pods):** pods that mount both the default Kubernetes ServiceAccount token and `$AWS_WEB_IDENTITY_TOKEN_FILE` or `$AZURE_FEDERATED_TOKEN_FILE` now send the cloud-projected token (or Entra ID access token when `audience` is `api://...`) instead of the ServiceAccount token. Deployments relying on a `kubernetes` trust policy matched to the ServiceAccount token should either update the trust policy or set `nexus.wif.provider=kubernetes` explicitly. Both `nexus-spring-boot-starter` and `nexus-openfeature-spring-boot` ship at `0.20.1`.

## [0.20.0] - 2026-12-05

### Added

- **Azure AKS Workload Identity Entra ID `client_assertion` exchange (`provider=azure`, and `auto` when the Azure federated token file branch is selected):** when `$AZURE_FEDERATED_TOKEN_FILE` is set and `audience` starts with `api://`, the SDK exchanges the projected federated JWT at `${AZURE_AUTHORITY_HOST}/${AZURE_TENANT_ID}/oauth2/v2.0/token` for an Entra ID access token scoped to `<audience>/.default` (strictly validating `audience`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST` with HTTPS enforcement, refusing redirects, bounding responses to 64 KiB, and redacting credentials and error bodies). When `audience` does not start with `api://`, the backward-compatible direct `$AZURE_FEDERATED_TOKEN_FILE` path is preserved; when `$AZURE_FEDERATED_TOKEN_FILE` is absent, Azure IMDS is used with the same strict `api://<client-id>` audience validation (rejecting non-ASCII characters, `?`, `#`, and slash-only IDs).

## [0.19.0] - 2026-11-27

### Added

- **`X-Nexus-SDK` telemetry header:** every Nexus HTTP and SSE request sends `X-Nexus-SDK: spring-boot/<version>`, sourced automatically from build metadata.
- **Snapshot-change subscription (`NexusClient.onSnapshotChange`):** notifies subscribers after new sync snapshots or recovery from `environment_disabled`/`service_locked`.
- **OpenFeature `EventProvider`:** `NexusProvider` extends `EventProvider`, emits `PROVIDER_CONFIGURATION_CHANGED` on snapshot updates, invalidates `TargetingMemo`, and clears operational holds on sync recovery.
- **`NexusRateLimitedException.retryAfter()`:** exposes the server-supplied `Retry-After` duration on HTTP 429 responses when present.

### Security & Hardening

- **Spring Boot auto-configuration & Actuator:** isolated `SanitizingFunction` into unconditional `NexusActuatorAutoConfiguration` masking all relaxed forms of `nexus.api-key` (`NEXUS_API_KEY`, `nexus.api-key`, `nexus.apiKey`, `nexus.api_key`), `WESTYX_DEV_TOKEN`, and `/actuator/configprops` `apiKey`; switched `OnNexusEndpointCondition` to Spring Boot `Binder` relaxed binding; added `@AutoConfiguration(afterName = ...)` for Boot 3/4 Jackson ordering, `getIfUnique()` lookups (preferring Boot 4 `JsonMapper`), `SmartLifecycle` SSE startup (including lazy initialization), and fail-closed implicit WIF when `nexus.base-url` is set without credentials.
- **File-type secrets (`FileSecrets`):** loops writes until all bytes are flushed, stores files inside a per-client `0700` temp directory (owner-only ACLs on non-POSIX) with opaque random filenames (no key or value hashes in filenames or logs), swaps paths before deleting superseded files on rotation, and synchronizes `materialise()`/`cleanup()` with a `closed` guard.
- **Bounded reads & error parsing:** enforces explicit oversize failures (`MAX + 1`) on `/v1/sync`, `/v1/flags/evaluate-ab`, `/v1/auth/token-exchange`, GCP/Azure IMDS, local WIF token files, developer credentials, and SSE lines; parses RFC-3339 offsets via `OffsetDateTime` in quarantine responses, ignores expired quarantines, matches the backend AB-addon 403 error code explicitly, and caps `streamIdleTimeout` at 24 hours.
- **Sync & SSE resilience:** halts background sync and SSE reconnects on terminal 401/404/410 statuses, coordinates SSE 402 with the billing retry interval, requires a 30-second stream stability window before resetting backoff counters, adds jittered backoff, coalesces concurrent `sync()` calls, and deduplicates/cancels `auth_expiring` refresh threads.
- **OpenFeature `TargetingMemo` & `toValue`:** keys memo and in-flight coalescing on `(targetingKey, canonicalised attributes)`, replaces per-miss sorting with bounded O(1) LRU eviction and capped `inFlight`, uses wraparound-safe `nanoTime` comparisons, preserves whole-number decimals (`stripTrailingZeros()`) with a scientific-exponent guard, and contains throwing loggers.
- **WIF & client validation:** lazily creates and closes IMDS `HttpClient` and AWS `DefaultCredentialsProvider`, validates `awsRegion` syntax, enforces strict `api://<client-id>` Azure IMDS audiences, uses a proportional refresh window for short sessions (`<= 120 s`), adds single-shot 401 WIF refresh-and-retry, preserves `423`/`403` holds across session refresh, validates `WIFDeveloperSource` with `NOFOLLOW_LINKS` and owner checks, restricts `baseUrl` strictly to `https` (or loopback `http`) without userinfo/query/fragment (redacting userinfo in errors), rejects control characters in `apiKey` and custom `HttpClient` instances with redirects or cookies, returns unmodifiable maps from `getAllConfigs()`/`getAllFlags()`, enforces `KIND_FRONTEND` across all secret operations, and uses RFC 3986 path-segment encoding.
- **Dependencies & CI:** updated pinned Jackson to `3.1.8` / `2.21.8` and Spring Boot matrix to `3.5.16` / `4.0.10` / `4.1.3`; enabled SpotBugs + find-sec-bugs on `openfeature/pom.xml`, gated publish jobs on all test/lint checks, and hardened `ci_settings.xml` permissions.

## [0.18.1] - 2026-11-19

- **OpenFeature `423 service_locked` hold:** uses a timed suppression window (default 5 minutes) matching `environment_disabled`, so `evaluateAB` recovers automatically once the lockdown is lifted.
- **Virtual threads:** switches `sessionLock` from `synchronized` to `ReentrantLock` to avoid pinning carrier threads during token-exchange HTTP calls on JDK 21-23.

## [0.18.0] - 2026-11-19

- **HTTP 423 `service_locked`:** adds `NexusServiceLockedException` and `NexusStreamObserver.FALLBACK_REASON_SERVICE_LOCKED`; stops SSE reconnects immediately and halts background sync retries until an explicit `sync()` succeeds.
- **OpenFeature provider:** suppresses repeated `evaluateAB` requests while the service is locked down, serving the cached snapshot as `STALE`.

## [0.17.0] - 2026-11-12

### Breaking changes

- **`ExchangePayloadSource.resolveCredential(ExchangeContext)` returns an `ExchangeCredential`** -
  `ExchangeCredential.oidc(token)` or `ExchangeCredential.awsIam(headers, body)` - and the SDK writes
  the token-exchange body. It replaces `String buildPayload(ExchangeContext)`; a custom source that
  built `{"oidc_token": ...}` returns `ExchangeCredential.oidc(token)` instead.
  `ExchangePayloadSource.ofOidcToken(...)` is unchanged.
- **An expired developer credential throws `NexusSessionExpiredException`**; a missing one still
  throws `NexusWIFNotConfiguredException`.
- **A blank token from `ExchangePayloadSource.ofOidcToken` throws `NexusWIFNotConfiguredException`**,
  as that exception's contract states; it threw `NexusWIFTokenExchangeFailedException`.

### Added

- `NexusApiException` (`statusCode()`, `errorCode()`, `operation()`) for any status no specific
  exception describes, and `NexusEnvironmentDisabledException` for
  `403 {"error":"environment_disabled"}` on sync, the evaluations, the writes, the stream and the
  token exchange. While it holds, the background refresh waits five minutes between attempts with
  one warning, and the stream falls back with `FALLBACK_REASON_ENVIRONMENT_DISABLED` without
  counting a failure; a successful sync clears it. The code is read from a bounded prefix of the
  body, never the body text.
- `getSyncErrors()` and `SyncError`: the resources the server did not deliver, each logged once as a
  warning; `NexusConfig.logSyncErrors(false)` / `nexus.log-sync-errors=false` turns the warning off.
- The startup summary `nexus: client loaded`, naming the configs, secrets and flags the first sync
  delivered - never a value. The starter shows it through SLF4J at `INFO`;
  `WESTYX_NEXUS_LOG_STARTUP=1` writes it to stderr from a client created without a logger.
- `NexusLogger.warn` (a logger without it receives warnings at `info`); `Slf4jNexusLogger` maps it to
  `WARN`.
- `NexusConfig.streamIdleTimeout` / `nexus.stream-idle-timeout` (default 90 s): a stream that delivers
  nothing, not even a keepalive, for that long is closed and reconnected.
- The OpenFeature provider serves the snapshot as `STALE` while the environment is switched off and
  stops calling evaluate-ab for the `addonSuppression` window.

### Changed

- A `429` raises `NexusRateLimitedException` on every path, or `NexusQuarantinedException` when it
  carries a quarantine body; an unexpected status on sync raises `NexusApiException` instead of a
  wrapped `IOException`.
- CI tests Spring Boot 3.5.16, 4.0.9 and 4.1.2, runs the suite and the OpenFeature provider on JDK 17,
  21 and 25, and pins every image to a patch tag. Built against Spring Boot 4.0.9.

### Fixed

- Concurrent `sync()` calls apply one at a time, so an older response can no longer replace a newer
  one.
- A successful stream connection, and the cooldown, reset the failure count and the backoff; drops
  hours apart no longer add up to a fallback.
- A WIF refresh that fails while the session is still valid no longer fails the request; an expired
  session falls back to the `apiKey`, or throws `NexusSessionExpiredException` with the refresh
  error as its cause; a credential that is gone throws `NexusWIFNotConfiguredException` at once.
- `disconnectStream()` ends a read blocked on a silent connection.
- Error bodies (and the token-exchange response) are read only up to their bound instead of in full.

## [0.16.0] - 2026-09-30

### Added
- An unset `NexusConfig.baseUrl` / `nexus.base-url` is read from `WESTYX_SERVICE_ENDPOINT` at `NexusClient.create`; `NexusConfig.SERVICE_ENDPOINT_ENV` names it. The auto-configuration activates when either is present.
- With no `nexus.api-key` and `nexus.wif.enabled` unset, the starter enables WIF with the configured provider.

### Changed
- `NexusConfig.Builder.build()` no longer requires `baseUrl`; `NexusClient.create` reports a missing endpoint naming both sources.
- Javadoc examples use the `<slug>.westyx.dev` service host.

## [0.15.0] - 2026-08-25

Hardening from the cross-SDK audit: the secret guard now honours the backend's
own key classification, a broken consumer logger can no longer take the client
down, and the cached snapshot never renders a secret.

### Fixed

- **A key the backend reports as public is refused secrets even without the `wxp_` prefix.** The guard treats a key as public when either the configured key's prefix or the server's `key_type` says so, and `getKeyType()` reports the same effective type. A public key issued without the prefix previously reached `getSecret`.
- **A consumer `NexusLogger` that throws no longer takes the SDK down.** All internal logging routes through a containing wrapper, so a logging-sink failure - a broken appender, a full disk - is dropped rather than propagated into `create()`, a read, or the stream thread. The stream observer was already contained.
- **The cached snapshot no longer renders a secret.** `SyncSnapshot.toString()` prints counts only, with no secret names or values, so logging a snapshot cannot leak one.
- **A sync interrupted with `Thread.interrupt()` re-raises the interrupt** and wraps the cause in a `NexusException`, rather than swallowing the cancellation.

## [0.14.0] - 2026-08-10

A typed WIF provider, typed configuration factories, a real extension point for
a non-OIDC credential, and a new `developer` provider for local development.

### Breaking changes

- **`WIFConfig` is built with a factory per provider, not one flat builder.** `WIFConfig.kubernetes()`, `WIFConfig.aws()`, `WIFConfig.awsIam(region)`, `WIFConfig.gcp(audience)`, `WIFConfig.azure(audience)`, `WIFConfig.azureFederated()`, `WIFConfig.developer()`, `WIFConfig.auto()` and `WIFConfig.custom(source)`. `WIFConfig.builder()`, `provider(String)`, `tokenSource(Supplier<String>)`, `audience(String)` and `awsRegion(String)` are gone, as are the `PROVIDER_*` string constants. A provider's options now live on the factory that owns them, which is what makes a meaningless combination impossible to write: measured on `0.13.0`, `provider("aws_iam")` together with a `tokenSource` produced `{"oidc_token": …}` and never signed an STS request, the opposite of what the javadoc promised.
- **`WIFConfig.provider()` returns `WIFProvider`**, a new enum with `wireValue()` and `fromWireValue(String)`. It is `null` for a `WIFConfig.custom(...)` configuration, which is not one of the discoverable providers.
- **`nexus.wif.provider` is bound as an enum.** `aws_iam`, `aws-iam`, `AWS_IAM`, `awsIam` and `NEXUS_WIF_PROVIDER=aws_iam` all resolve to the same value, and an unknown one fails the context start naming the property, the value, its origin and every valid name. Migration: nothing to change unless the value was outside the set.
- **`ExchangePayloadSource` is public and takes an `ExchangeContext`.** `String buildPayload(ExchangeContext)` replaces `String buildPayload()`. `ExchangePayloadSource.ofOidcToken(supplier)` keeps the plain OIDC case a one-liner.
- **The `X-Nexus-Server-ID` value is the authority the request actually carries.** It is built from the base URL as host plus a port only when it is not the scheme's default, with any userinfo excluded - which is what the JDK HTTP client puts in `Host`, and therefore what the server compares the signature against. A base URL written `https://host:443` or carrying `user:pass@` previously signed a value the server could not match.

### Added

- **A `developer` WIF provider.** With the credentials written by `westyx dev setup`, an application on a developer machine authenticates as itself against a WIF-enforced service. The credential is an already-issued Nexus session used directly as the bearer, so no token exchange takes place. Discovery is `$WESTYX_DEV_TOKEN` first, then the CLI's `dev-credentials.json`, whose entry is selected by matching the configured base URL; an entry already inside the 60-second pre-emptive refresh window is refused with the command to renew it, and the file is refused if it is readable beyond its owner. It is the last provider `auto` considers, so a cloud identity always wins, and it adds no dependency - the file is read through the SDK's existing JSON codec seam, so both Jackson majors keep working.
- **`WIFConfig.custom(ExchangePayloadSource)`** - build the whole token-exchange body yourself, so a credential the SDK has no provider for can be expressed. It receives an `ExchangeContext` carrying the server identity, the resolved audience and the codec to serialise with.
- **The API key is masked on `/actuator/configprops` and `/actuator/env` even with `show-values` turned on.** The starter registers a `SanitizingFunction` when the actuator is on the classpath. Boot 3+ has no key-name-based masking, so without this the key is printed in full the moment an operator turns values on to debug a configuration problem.

### Fixed

- **The session token no longer reaches a rendered form.** `SyncSnapshot.SecretEntry`, the internal session record and the developer credential entry are records, whose generated `toString()` printed the value they carry; each now renders a redacted form.

## [0.13.0] - 2026-08-06

Closes the Spring Boot cells of the cross-SDK audit: billing-402 recovery,
configuration validation, and the composite large-integer contract in the
OpenFeature provider.

### Breaking changes

- **Configuration is validated at `NexusClient.create`, never coerced.** A zero or negative `ttl`, an empty `sseReconnectCooldown`, or a cooldown entry below one minute is rejected with the new `NexusConfigException`, which carries the offending option name (and, for a cooldown entry, the index in the message). These values were previously replaced silently - a zero TTL became 60 s, `-5` minutes became one minute, an empty array became the default schedule. Migration: leave the option unset (`null`) for the default. A bad value bound through `application.properties` fails the context start with the option name in the failure chain.
- **The OpenFeature provider carries an integer larger than the `Value` integer slot as its exact decimal text inside an object or array resolution.** The structure the consumer asked for exists, so one oversized field must not cost the whole object - and a double would be a different number (`9007199254740993` came back as `9.007199254740992E15`, reported as a success). An integer that fits stays an integer, a genuinely fractional number stays a double, and the scalar `getIntegerEvaluation` still answers `TYPE_MISMATCH` for the same value on purpose. Code reading such a field with `asInteger()` or `asDouble()` must read `asString()`.

### Fixed

- **A 402 Payment Required throttles the background refresh instead of ending it.** The SDK retries one sync every five minutes, and any successful sync - a `304 Not Modified` included - clears `isBillingOverdue()`. Previously one 402 stopped background refresh for the life of the process, and a manual `sync()` answered 304 did not recover it; settling the invoice now restores service without a restart. A 402 from the evaluate-ab or write endpoints arms the same throttle rather than a permanent halt.
- **A server-supplied quarantine `expires_at` is clamped to 24 hours**, so one absurd timestamp cannot park the background sync for the life of the process.

## [0.12.0] - 2026-08-03

### Breaking changes

- **`NexusClient.evaluateAB` takes `Map<String, String>` attributes** instead of `Map<String, Object>`. The endpoint binds them as a string-to-string map and cohort conditions compare them as strings, so a non-string value was always rejected with a `400`; the signature now says what the endpoint accepts. A `null` value is treated as unset and dropped rather than sent. Formatting the value at the call site is what lets you control exactly what the cohort rule is matched against.
- **The OpenFeature provider reports `FLAG_NOT_FOUND` for an unknown boolean flag** instead of resolving your default with reason `STATIC`. Code switching on the reason sees the new value for a flag key the snapshot does not define - most often a typo.
- **`getIntegerEvaluation` no longer narrows a number.** A fractional value, or one outside `int` range, now resolves as `TYPE_MISMATCH` with your default. Previously `3.14` resolved as `3` and a value above `Integer.MAX_VALUE` wrapped, both reported as successful static resolutions. If you relied on the narrowing, the config's type is what to change.
- **`getObjectEvaluation` returns a structured `Value`** instead of the config's JSON text. `asStructure()` and `asList()` now work on it; code that called `asString()` and parsed the result itself must read the structure instead.

### Added

- **Per-user targeting in the OpenFeature provider.** A boolean evaluation whose `EvaluationContext` carries a targeting key is evaluated for that identity through the AB Testing add-on and reports `TARGETING_MATCH`. One request covers every flag in the snapshot, chunked at the endpoint's 200-key limit, and the results are memoised per identity - so twenty flag evaluations for one user cost one call. Concurrent evaluations for the same identity coalesce into a single request. `CACHED` marks a memoised result, `STALE` a failed request served from the snapshot, and `STATIC` both an evaluation with no identity and a project without the add-on - where the provider also stops calling for five minutes, a throttle that expires on its own rather than a latch.
- **`NexusProviderOptions`** - `targetingTtl` (30 s), `maxTargetingKeys` (10 000), `addonSuppression` (5 min) and a `NexusLogger`, each validated when the options are built with the option named in the failure.
- **`NexusClient.findFlag(String)`** returns `Optional<Boolean>`, distinguishing a flag that does not exist from one that exists and is off. `getFlag` is expressed in terms of it, unchanged in behaviour.
- **Nested objects and arrays are traversable** through an object evaluation, and a JSON null keeps its position rather than collapsing an array.

### Changed

- **The provider's type-mismatch message names the type that arrived**, so a mistyped config is findable without reading the snapshot.
- **The OpenFeature provider is tested on JDK 17 and 21**, matching the starter's own matrix. It holds state across evaluations now, which is the part of this repo where a JDK difference would show.
- `STALE` is emitted as a string literal, because the OpenFeature Java SDK's `Reason` enum does not define it although the specification does. Compare against `"STALE"`.

## [0.11.0] - 2026-07-28

### Changed
- **Spring Boot baseline is now 4.0**, and one artifact serves Spring Boot 3.5 through 4.1. The whole
  Spring Boot 3.x line left open-source support on 2026-06-30, so the starter is built against 4.0 -
  the oldest line still receiving security patches - and tested against 3.5.16, 4.0.7 and 4.1.0 on
  every pipeline run. Everything the auto-configuration uses (`@AutoConfiguration`, the
  `@ConditionalOn*` family, `@ConfigurationProperties`, the registration file name) is identical
  across both framework majors, so no split artifact is needed.
- **Java baseline stays 17.** Spring Boot 4.1 requires only 17, Java 17 is still maintained by every
  vendor, and nothing here needs a newer API. CI additionally runs the suite on JDK 21.
- **BREAKING: `NexusClient.getConfig` / `getAllConfigs` now return `JsonValue`** (new, in
  `dev.westyx.nexus.json`) instead of a Jackson `JsonNode`. `JsonValue` is an immutable JSON tree with
  `isString()` / `asString(default)` / `asInt(default)` / `get(field)` / `get(index)` / `properties()`
  accessors, plus `toJson()` when you want to bind it yourself. Absent lookups return
  `JsonValue.missing()` rather than `null`, so accessor chains need no null checks.
  Rename `asText()` to `asString()` and `isTextual()` to `isString()` at call sites.
- **BREAKING: `NexusConfig.objectMapper(...)` is replaced by `NexusConfig.jsonCodec(...)`**, taking a
  `NexusJsonCodec`. `Jackson2Codec.using(mapper)` and `Jackson3Codec.using(mapper)` wrap an existing
  mapper. Spring Boot applications need no change: the auto-configuration bridges the application's own
  `ObjectMapper` bean on either major, so `getConfigAs` keeps honouring your modules and naming strategy.
- **Jackson is no longer a hard dependency.** Both majors are declared `<optional>`, and the SDK selects
  an adapter from the classpath at startup - Jackson 2 for a Spring Boot 3 application, Jackson 3 for a
  Spring Boot 4 one. Nothing pulls a second JSON library into either. This is what removes the SDK's
  reason to care which Spring Boot major you are on.
- Dependencies current: SLF4J 2.0.18, AWS SDK for Java v2 2.49.4, OpenFeature SDK 1.21.0, JUnit 5.14.1.

### Security
- **File-type secrets are written `0600`, owner-only.** The mode is applied at creation rather than by a
  chmod afterwards, so there is no window in which the file exists with looser permissions, and the file
  is opened `CREATE_NEW` + `NOFOLLOW_LINKS` so the SDK never writes a secret through a symlink or a file
  planted at the path. On Windows the file inherits the temp directory ACL, as before. If you materialise
  file-type secrets on a shared host, rotate them after upgrading.
- **Each client scopes its materialised paths with an instance id**, so two clients in one process holding
  the same secret get separate files and one client's `close()` cannot remove the other's.
- **SLF4J messages are collapsed to a single line** before being logged, so no value can terminate a log
  record early and forge the next one.
- **`SecureRandom` is shared** rather than instantiated per client, and the reconnect-schedule array is
  copied in and out of `NexusConfig` so a caller cannot rewrite the SDK's live schedule after the fact.

### Added
- **SpotBugs + find-sec-bugs run in the build** (`mvn verify`) and in CI. This SDK previously had no
  static analysis of any kind. The first run produced 27 findings: the nine real ones are fixed, and the
  eighteen false positives are excluded one by one with a written reason in `spotbugs-exclude.xml`.
- **The OpenFeature provider now has a CI test job.** It was only ever built with `-DskipTests`.
- Tests for what previously had none: the auto-configuration actually activating in an application
  context (the failure mode that leaves a green build and no beans), adapter parity between the two
  Jackson majors, single-major classpaths under dedicated Maven profiles, file-secret permissions and
  per-client isolation, and a guard that fails if a Jackson type reappears outside the two adapters.

### Fixed
- **Owned `HttpClient` instances are now released on `close()`** where the runtime supports it. On
  Java 21+ the client keeps a selector thread and a connection pool alive until garbage collection;
  the SDK now calls `shutdownNow()` when it is available (Java 17 has no shutdown API, and there the
  call is skipped).
- Dead `host` field removed from `NexusClient`; `connectAndReadStream` declares its actual exceptions
  instead of `Exception`; the quarantine-body parser catches `RuntimeException` rather than `Exception`.


## [0.10.0] - 2026-07-05

- Version alignment across the Westyx Nexus SDK suite.

## [0.9.0] - 2026-07-03

### Added
- **`aws_iam` WIF provider** - Workload Identity Federation for AWS compute that has IAM credentials but no OIDC token (ECS/Fargate, Lambda, plain EC2). The SDK SigV4-signs an STS `GetCallerIdentity` request with the workload's IAM credentials and lets Nexus replay it; the request is never sent to AWS. The base-URL host is signed into `X-Nexus-Server-ID`, so a captured signed request is valid for this one service only - nothing to configure. Select it explicitly with `nexus.wif.provider=aws_iam` (or `WIFConfig.builder().provider(WIFConfig.PROVIDER_AWS_IAM)`); it is never auto-detected. A fresh request is signed on every session refresh so the SigV4 timestamp stays inside STS's ~15-minute window.
- **`nexus.wif.aws-region`** (`WIFConfig.Builder#awsRegion`) - optional AWS region for the `aws_iam` STS endpoint. When unset the region is resolved from the standard AWS region chain (env, shared config, EC2 IMDS fallback).
- **Optional AWS SDK for Java v2 dependency** - `software.amazon.awssdk:auth` + `:regions` are declared `<optional>true</optional>`, so they are NOT pulled into consumer applications. An app selecting `provider=aws_iam` must add both explicitly; the SDK throws an actionable `NexusWIFNotConfiguredException` naming the Maven coordinates when the classes are absent.

### Security
- **F-1A - Azure IMDS audience guard** - the Azure IMDS path now refuses the generic default audience (`westyx-nexus` or blank). It requires `nexus.wif.audience` set to the app registration's Application ID URI (`api://<client-id>`) and requests exactly that as the IMDS `resource`, so the returned token carries an `aud` the backend can validate. The AKS Workload Identity projected token file (`$AZURE_FEDERATED_TOKEN_FILE`) is preferred when present, in which case no SDK-side resource string is involved.
- **Probe-based auto-detect** - auto-detection now probes the actual credential material rather than trusting environment variables that are unset on real GCE/AKS/plain-VM nodes: it stats the Kubernetes / AWS IRSA / Azure federated token files and live-probes the GCP and Azure metadata servers with a ~1 s timeout. Order: k8s file -> AWS IRSA file (env set AND file exists) -> Azure federated file -> GCP metadata probe -> Azure IMDS probe. `aws_iam` is never in the chain.
- **GCP identity request now includes `&format=full`** so the returned identity token carries the full instance claim set the backend expects.
- **`expires_in` guard** - a missing / zero / negative `expires_in` in the token-exchange response is now treated as an exchange failure (prevents a refresh storm where `expires_at = now` re-exchanges on every call); absurdly large values are clamped to 24 h and every accepted value has a 60 s floor.
- **Bounded reads** - metadata/IMDS responses are capped at 64 KiB and the token-exchange response at 1 MiB, so a rogue/spoofed responder cannot stream an oversized body.
- **Metadata client hardening** - the metadata/IMDS HTTP client no longer follows redirects and no longer honors the system/environment proxy.
- **https enforcement** - `NexusClient.create` now rejects a non-`https` base URL at construction; plain `http` is allowed only for loopback (`localhost`, `127.0.0.0/8`, `::1`) for local development.
- No tokens or response bodies are placed in exception messages or logs (AWS credential-resolution failures report the exception class only).

## [0.8.0] - 2026-06-16

### Added
- **OpenFeature provider** - new `nexus-openfeature-spring-boot` Maven module at `openfeature/`.
  Wrap any `NexusClient` in a `NexusProvider` and register it as the global OpenFeature provider:
  `OpenFeatureAPI.getInstance().setProvider(new NexusProvider(client))`.
- Boolean flags resolved via `NexusClient.getFlag(key, default)`.
- String / double / integer / object configs resolved via `NexusClient.getConfig(key)` (returns
  `Optional<JsonNode>`); missing keys yield `FLAG_NOT_FOUND`, wrong types yield `TYPE_MISMATCH`.
- `EvaluationContext` accepted but ignored - Nexus has no per-user targeting. All successful
  evaluations return `STATIC` reason.

## [0.6.0] - 2026-06-10

### Added
- **SSE reconnect after polling fallback** - after the SSE stream falls back to TTL polling (due to max
  transport errors or rate-limiting), the SDK now schedules a reconnect attempt. `sseReconnectCooldown`
  controls the delay, clamped to `[1 s, 300 s]`. Previously the stream stayed in polling mode
  indefinitely until the client was restarted.



## [0.5.1] - 2026-06-03

### Security
- Response bodies no longer embedded in exception messages. All HTTP error paths (evaluateAB, setSecret, deleteSecret, deleteSecretVersion, WIF token exchange, sync 429, sync default) now report status codes only.
- File-type secret temp file paths now hash the key name with SHA-256; the key name is never visible on the filesystem.
- `NexusSecretNotFoundException` message truncates the key name to 128 characters.
- All WIF token sources (Kubernetes, AWS, GCP, Azure) now strip whitespace from token values, preventing silent auth failures from trailing newlines.

### Fixed
- `connectAndReadStream()` now refreshes the WIF session before each SSE reconnect attempt; previously an expired session during a reconnect backoff caused a permanent fall-through to TTL polling.

### Changed
- CI: separate `test:maven` stage runs on every MR and `main` push; tests no longer tied to the publish tag. Trigger regex hardened with `$` end anchor. MR and main branch pipeline triggers added. `publish:maven` job verifies the tag commit is an ancestor of `origin/main` before deploying.

## [0.5.0] - 2026-06-01

### Added
- `setSecret(String key, String value)` - creates or updates a secret (SK key only, POST /v1/secrets)
- `deleteSecret(String key)` - deletes all versions of a secret (SK key only, DELETE /v1/secrets/:key)
- `deleteSecretVersion(String key, int version)` - deletes a specific version (SK key only, DELETE /v1/secrets/:key?version=N)
- `NexusRateLimitedException` - thrown on 429 responses from write endpoints
- `NexusPublicKeyException` - thrown when a PK key is passed to a write operation

## [0.4.0] - 2026-05-28

### Changed
- Path prefix updated from `/api/v1/` to `/v1/` for all endpoints
- Added `NexusQuarantinedException` for 429 quarantine responses
- Added `onQuarantined(String reason, Instant expiresAt)` to `NexusStreamObserver`
- Removed deprecated `is_public` field from `ConfigEntry`

## [v0.3.1] - 2026-05-13

### Added
- The SSE stream now honors the `Retry-After` header on 429 responses: when the header is present and parseable (delta-seconds), the SDK sleeps the indicated duration (clamped to 5–300 seconds), emits `onFallback(FALLBACK_REASON_RATE_LIMITED)`, and reconnects automatically without incrementing the transport-failure counter.
- When the 429 response has no parseable `Retry-After` header, the historical terminate-on-429 + TTL-polling fallback behaviour is preserved.

## [v0.3.0]

- AB testing batch evaluation, file-type secrets.

## [v0.2.0]

- Workload identity (WIF), observer hooks, 402 billing, service kind, split HTTP clients.

## [v0.1.0]

- Initial Spring Boot SDK release.