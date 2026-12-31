# From the repository root:
#   Image   : docker build -f deploy/docker/Dockerfile -t rakitra-waf .
#   Packages: docker build -f deploy/docker/Dockerfile --target packages --output dist .
#   Offline : docker build -f deploy/docker/Dockerfile --target offline --output dist/offline .
#   Alpine  : docker build -f deploy/docker/Dockerfile --target apk --output dist/apk .
# The libraries are built in stages of their own (*-dependencies), which CI keeps in a cache. A
# release does not use that cache.
# The images are pinned by digest. For a newer image, change the version and the digest together.
# For a release, add --build-arg RAKITRA_WAF_RELEASE_KEY="$(cat release.pub)".

FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS web
WORKDIR /src/web
RUN npm install --global pnpm@12.11.2
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web ./
RUN pnpm build
RUN pnpm sbom --sbom-format cyclonedx --sbom-type application --out /src/sbom-web.cdx.json

# Tools that their makers publish ready to run. For a newer one, change the version and both sums.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS tools
COPY deploy/docker/tools.sh /
RUN sh /tools.sh

# Licenses of everything that is part of the program, for the packages and the image.
FROM tools AS licenses
WORKDIR /src
COPY . .
COPY --from=web /src/web/dist web/dist
RUN sh deploy/package/licenses.sh /THIRD-PARTY-LICENSES.txt

# List of the libraries in the static program (CycloneDX SBOM).
FROM tools AS sbom
WORKDIR /src
COPY . .
RUN cargo cyclonedx --format json --target "$(uname -m)-unknown-linux-musl" \
        --manifest-path crates/rakitra-waf/Cargo.toml \
    && mv crates/rakitra-waf/rakitra-waf.cdx.json /sbom.cdx.json

FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS skeleton
WORKDIR /src
COPY . .
RUN sh deploy/docker/skeleton.sh /skeleton

# Bookworm, so that the program runs on glibc 2.36 and newer (Debian 12, Ubuntu 24.04).
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS glibc-dependencies
# cmake builds zlib-ng for Pingora, perl builds OpenSSL.
RUN apt-get update && apt-get install --yes --no-install-recommends cmake perl
RUN cargo install --locked cargo-deb@3.8.0 cargo-generate-rpm@0.21.1
WORKDIR /src
COPY --from=skeleton /skeleton ./
COPY deploy/docker/dependencies.sh /
# Empty means all cores. Lower it if the build runs out of memory.
ARG JOBS=""
RUN sh /dependencies.sh ${JOBS:+--jobs "$JOBS"}

FROM glibc-dependencies AS build
COPY . .
COPY --from=web /src/web/dist web/dist
# Public key used to check updates. Without it, updates are refused.
ARG RAKITRA_WAF_RELEASE_KEY=""
ARG JOBS=""
RUN cargo build --release --locked --package rakitra-waf ${JOBS:+--jobs "$JOBS"}

FROM build AS package
COPY --from=licenses /THIRD-PARTY-LICENSES.txt target/THIRD-PARTY-LICENSES.txt
# The release profile already strips symbols, so this is not done again.
# RPM rejects "-" in a version. "~" keeps a pre-release older than its release, as in .deb.
RUN version="$(cargo pkgid --package rakitra-waf | sed 's/.*[#@]//' | tr - '~')" \
    && cargo deb --package rakitra-waf --no-build --no-strip --output /dist/ \
    && cargo generate-rpm --package crates/rakitra-waf --set-metadata "version = \"$version\"" --output /dist/ \
    && cd /dist && sha256sum *.deb *.rpm > SHA256SUMS

FROM scratch AS packages
COPY --from=package /dist/ /

# Static (musl) program for almost any Linux, packed as an offline package.
FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS musl-dependencies
RUN apk add --no-cache build-base cmake perl linux-headers
WORKDIR /src
COPY --from=skeleton /skeleton ./
COPY deploy/docker/dependencies.sh /
ARG JOBS=""
RUN sh /dependencies.sh ${JOBS:+--jobs "$JOBS"}

FROM musl-dependencies AS musl
COPY . .
COPY --from=web /src/web/dist web/dist
ARG RAKITRA_WAF_RELEASE_KEY=""
ARG JOBS=""
RUN cargo build --release --locked --package rakitra-waf ${JOBS:+--jobs "$JOBS"}
RUN mkdir -p /out/run/rakitra-waf /out/var/lib/rakitra-waf

FROM musl AS offline-package
COPY --from=sbom /sbom.cdx.json /tmp/sbom.cdx.json
COPY --from=web /src/sbom-web.cdx.json /tmp/sbom-web.cdx.json
COPY --from=licenses /THIRD-PARTY-LICENSES.txt target/THIRD-PARTY-LICENSES.txt
RUN sh deploy/package/tarball.sh /dist /tmp/sbom.cdx.json /tmp/sbom-web.cdx.json

FROM scratch AS offline
COPY --from=offline-package /dist/ /

FROM ghcr.io/goreleaser/nfpm:v2.49.2@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61 AS nfpm

FROM musl AS alpine-package
COPY --from=licenses /THIRD-PARTY-LICENSES.txt target/THIRD-PARTY-LICENSES.txt
COPY --from=nfpm /usr/bin/nfpm /usr/bin/nfpm
RUN sh deploy/package/apk/build.sh /apk

FROM scratch AS apk
COPY --from=alpine-package /apk/ /

# What CI keeps in its cache: the libraries, and the tools for .deb and .rpm.
FROM scratch AS glibc-cache
COPY --from=glibc-dependencies /dependencies.sh /

FROM scratch AS musl-cache
COPY --from=musl-dependencies /dependencies.sh /

# Must stay last: this is what gets built without --target.
# The static program needs no libraries, so there is only a list of authorities and a user.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.title="Rakitra WAF" \
      org.opencontainers.image.description="Self-hosted web application firewall" \
      org.opencontainers.image.source="https://github.com/rakitra-apps/rakitra-waf" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=musl /src/target/release/rakitra-waf /usr/bin/rakitra-waf
COPY LICENSE /usr/share/doc/rakitra-waf/LICENSE
COPY --from=licenses /THIRD-PARTY-LICENSES.txt /usr/share/doc/rakitra-waf/THIRD-PARTY-LICENSES.txt
COPY --from=musl --chown=nonroot:nonroot /out/run/rakitra-waf /run/rakitra-waf
COPY --from=musl --chown=nonroot:nonroot /out/var/lib/rakitra-waf /var/lib/rakitra-waf
# Huge pages made the program use about 25 MB more memory, and not faster.
ENV MIMALLOC_ALLOW_THP=0
VOLUME /var/lib/rakitra-waf
EXPOSE 8080 8443
ENTRYPOINT ["/usr/bin/rakitra-waf"]
CMD ["run"]
