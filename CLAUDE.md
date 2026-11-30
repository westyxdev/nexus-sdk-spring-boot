# Nexus Spring Boot SDK (starter)

This is one of the Westyx Nexus SDKs - eight backend SDKs (Go, .NET, Node.js, Python, Spring Boot, Kotlin, PHP, Rust) and three browser SDKs (Angular, React, Vue) sharing one wire contract against the Nexus API. Two invariants apply everywhere: `is_public` was removed from the sync contract (2026-05-25) - a public (`wxp_`) key receives all configs and flags with no per-item visibility filter, and a secret operation is refused by key type/service kind instead; and every release is **tag-driven** - a pushed `vX.Y.Z` git tag on a commit reachable from `origin/main` triggers the publish pipeline, a `main` commit alone releases nothing. This file covers only this repository's own identity, build, test and release commands.

## Identity
- Artifact: `dev.westyx.nexus:nexus-spring-boot-starter` (Maven)
- Minimum: Java 17 (`maven.compiler.release` 17). Built against Spring Boot 4.0.9; the CI matrix tests 3.5.16, 4.0.9 and 4.1.2 on JDK 17, the suite also runs on JDK 21 and 25, and the artifact serves all three Boot lines.

## Build / test
- Build: `mvn package`
- Test: `mvn test`
- If a JDK/Maven is not installed, download to `/tmp/` and use from there (see hub) - never skip tests.

## Release
Tag-driven. Push a semver tag `vX.Y.Z` on a commit reachable from `origin/main`; CI sets the version from the tag (`mvn versions:set` from `CI_COMMIT_TAG`) and deploys to the Maven registry. Committing to `main` does not release. No tag = no release.

## Docs to update on release
- This repo's own README
- This SDK's wiki - a separate git repository (`spring-boot.wiki`)
- This SDK's page in the `public-documentation` repository's `sdks/spring-boot` directory, sibling to this repo
