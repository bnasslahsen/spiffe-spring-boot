---
description: "Get help with SPIFFE Spring Boot, contribute to it, and find the SPIFFE, SPIRE and Spring Boot resources behind it."
---

# Community, Contributing and Resources

SPIFFE Spring Boot is open source under the Apache License 2.0, and contributions are welcome.

## Get help

- **Questions and bugs:** open an issue on [GitHub](https://github.com/bnasslahsen/spiffe-spring-boot/issues). Include your Spring Boot version, your backend (such as SPIRE, with its version) and the startup log.
- **Security issues:** do not open a public issue; follow the [security policy](https://github.com/bnasslahsen/spiffe-spring-boot/blob/main/SECURITY.md).

## Contribute

1. Fork [the repository](https://github.com/bnasslahsen/spiffe-spring-boot) and create a branch.
2. Build and run every test with `./mvnw verify`. No agent, cluster or cloud account is needed. To also run the integration tests against a real SPIRE server and agent, use `./mvnw verify -Pspire` (needs Docker).
3. Sign off each commit (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
4. Open a pull request.

Good first contributions: documentation fixes, tests for edge cases, and support for more well-known socket paths.

The [contributing guide](https://github.com/bnasslahsen/spiffe-spring-boot/blob/main/CONTRIBUTING.md) covers the coding conventions, commit messages and the release process. [GOVERNANCE.md](https://github.com/bnasslahsen/spiffe-spring-boot/blob/main/GOVERNANCE.md) lists the maintainers and how decisions are made, and everyone taking part follows the [Code of Conduct](https://github.com/bnasslahsen/spiffe-spring-boot/blob/main/CODE-OF-CONDUCT.md).

## Repositories

<!-- cols: 2,3 -->
| Repository | Contents |
|-----------------------------|-------------------------------------------|
| [spiffe-spring-boot](https://github.com/bnasslahsen/spiffe-spring-boot) | The starter and its auto-configuration |
| [spiffe-spring-boot/site](https://github.com/bnasslahsen/spiffe-spring-boot/tree/main/site) | This website (built and deployed by the repository's "Site" workflow) |

## Learn more about SPIFFE

- [SPIFFE overview](https://spiffe.io/docs/latest/spiffe-about/overview/): the concepts behind workload identity.
- [SPIFFE Workload API specification](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md): the protocol the starter speaks.
- [Try SPIRE](https://spiffe.io/docs/latest/try/): run a SPIRE server and agent locally.
- [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi): mount the Workload API socket into Kubernetes pods.
- [java-spiffe](https://github.com/spiffe/java-spiffe): the SPIFFE library whose model types the starter uses.
- [Spring Boot SSL bundles](https://docs.spring.io/spring-boot/reference/features/ssl.html): the mechanism the `spiffe` bundle plugs into.

## License and trademarks

The code and this site are licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).

SPIFFE Spring Boot is an independent project. It is not affiliated with or endorsed by the SPIFFE project, the Cloud Native Computing Foundation, or Broadcom. SPIFFE® and SPIRE® are registered trademarks of The Linux Foundation. Spring® and Spring Boot® are trademarks of Broadcom Inc. and/or its subsidiaries. They are used here only to identify those projects and products.
