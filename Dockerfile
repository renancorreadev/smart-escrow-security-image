# syntax=docker/dockerfile:1.7
#
# Solidity security toolbox: Slither, Wake, Foundry, Echidna, Medusa, Halmos and the open-source Certora Prover behind
# one CLI (`sec`) for any Foundry project, plus Rust and Python for project-specific tools. Built for linux/amd64
# (GitHub runners) and linux/arm64 (Apple silicon), on native runners of each architecture. Every tool version is
# pinned here and every download is checksum-verified; bumping a tool is a pull request to this file.

ARG BASE=ubuntu:noble-20261120.1@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

# ---------------------------------------------------------------------------------------------------------- Certora
# The Prover is built from source (Kotlin + Rust, ~15 min): it is the slow layer, so it comes first and is cached.
FROM ${BASE} AS certora
ARG CERTORA_REF=8.21.0
ARG CERTORA_COMMIT=b65ac9c28aa22f5016bab6a586ae6625efa588ec
ARG RUST_VERSION=1.100.1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl git openjdk-21-jdk-headless \
      python3 \
 && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain "$RUST_VERSION" --no-modify-path
RUN git clone --branch "$CERTORA_REF" --depth 1 --recurse-submodules --shallow-submodules \
      https://github.com/Certora/CertoraProver.git /src/certora \
 && test "$(git -C /src/certora rev-parse HEAD)" = "$CERTORA_COMMIT"
ENV CERTORA=/opt/certora
# Gradle downloads hundreds of dependencies from the Plugin Portal and Maven Central, which sometimes fail or throttle
# shared CI runners (Gradle then reports a plugin as "not found", e.g. com.google.devtools.ksp). Up to 3 attempts, 60 s
# apart; later attempts are verbose. A real build error fails all three and is printed.
RUN mkdir -p "$CERTORA" && cd /src/certora \
 && for attempt in 1 2 3; do \
      if [ "$attempt" = 1 ]; then quiet=--quiet; else quiet=; sleep 60; echo "gradle attempt $attempt"; fi; \
      ./gradlew assemble --no-daemon $quiet --warning-mode=none && break; \
      [ "$attempt" = 3 ] && exit 1; \
    done \
 && cp scripts/certora_cli_requirements.txt "$CERTORA/requirements.txt" \
 && echo "$CERTORA_REF ($CERTORA_COMMIT)" > "$CERTORA/VERSION" \
 && test -f "$CERTORA/emv.jar" && test -f "$CERTORA/certoraRun.py"

# ---------------------------------------------------------------------------------------------------------- Python
# One virtual environment per tool, so their pinned dependencies never clash (halmos pins z3-solver, slither pins
# crytic-compile, wake pins its own stack). Built here, with a C toolchain for the few source-only wheels.
# Halmos is amd64 only: its pinned solvers (z3-solver 4.12.6.0, yices-solver) publish no Linux arm64 wheel. On Apple
# silicon, install Halmos natively (macOS arm64 wheels exist) or run this image with --platform linux/amd64.
FROM ${BASE} AS python
ARG TARGETARCH
ARG SLITHER_VERSION=0.11.6
ARG CRYTIC_COMPILE_VERSION=0.4.2
ARG WAKE_VERSION=5.0.0
ARG HALMOS_VERSION=0.3.3
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_QUIET=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates python3-dev python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY --from=certora /opt/certora/requirements.txt /tmp/certora-requirements.txt
RUN python3 -m venv /opt/venvs/slither \
 && /opt/venvs/slither/bin/pip install "slither-analyzer==$SLITHER_VERSION" "crytic-compile==$CRYTIC_COMPILE_VERSION"
RUN python3 -m venv /opt/venvs/wake && /opt/venvs/wake/bin/pip install "eth-wake==$WAKE_VERSION"
RUN python3 -m venv /opt/venvs/certora && /opt/venvs/certora/bin/pip install -r /tmp/certora-requirements.txt
RUN mkdir -p /opt/venvs/halmos && if [ "$TARGETARCH" = amd64 ]; then \
      python3 -m venv /opt/venvs/halmos && /opt/venvs/halmos/bin/pip install "halmos==$HALMOS_VERSION"; \
    fi

# ---------------------------------------------------------------------------------------------------------- Medusa
# Built from source: Medusa publishes no Linux arm64 binary. cgo is on (blst, c-kzg and zstd are C libraries).
FROM ${BASE} AS medusa
ARG TARGETARCH
ARG GO_VERSION=1.27.5
ARG GO_SHA256_AMD64=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
ARG GO_SHA256_ARM64=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb
ARG MEDUSA_REF=v1.5.1
ARG MEDUSA_COMMIT=540a483b7a2a35b0a6d210aeb6ae6015aa7a0f62
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*
RUN set -e; if [ "$TARGETARCH" = arm64 ]; then sha=$GO_SHA256_ARM64; else sha=$GO_SHA256_AMD64; fi; \
    curl -fsSL -o go.tgz "https://go.dev/dl/go$GO_VERSION.linux-$TARGETARCH.tar.gz"; \
    echo "$sha  go.tgz" | sha256sum -c -; tar -C /usr/local -xzf go.tgz; rm go.tgz
RUN git clone --branch "$MEDUSA_REF" --depth 1 https://github.com/crytic/medusa.git /src/medusa \
 && test "$(git -C /src/medusa rev-parse HEAD)" = "$MEDUSA_COMMIT" \
 && cd /src/medusa && CGO_ENABLED=1 /usr/local/go/bin/go build -trimpath -ldflags="-s -w" -o /opt/bin/medusa \
 && /opt/bin/medusa --version

# ---------------------------------------------------------------------------------------------------------- Binaries
FROM ${BASE} AS binaries
ARG TARGETARCH
ARG FOUNDRY_VERSION=v1.10.1
ARG FOUNDRY_SHA256_AMD64=577ba5548f74748c7e75bd324a98084b8812b1a34001b5c9527c832975ad06bc
ARG FOUNDRY_SHA256_ARM64=a040ac0f6ec0953ede57a7a130d46b43f185a5167feb69856e37ef03710b230d
ARG ECHIDNA_VERSION=2.4.0
ARG ECHIDNA_SHA256_AMD64=a77a90501dd6269e12807156e9d409b160ce0c87fbb36fe323a896a4fb7a2d1d
ARG ECHIDNA_SHA256_ARM64=9fd8536a7f6510b3177dd3f93d3b78c8c25883d4a1f4fda0ee6939c6ed59df65
ARG Z3_VERSION=4.15.4
ARG Z3_SHA256_AMD64=a41b690e89c343931471506cdc6d957b6044a200fd2d240cc017432afdff7d3e
ARG Z3_SHA256_ARM64=9e832578e28d9ed51a79b97948728a874854a3c38ee49e7aae05e7d6e0e93508
ARG CVC5_VERSION=1.5.0
ARG CVC5_SHA256_AMD64=1627d6a1debbb64d1f7ae3659233d8e14e1ac53db22c1f4e5663da8972ddd6a6
ARG CVC5_SHA256_ARM64=c45433d352b5ca1af8ccbccd222cc2e2fa4e7b0d83a7a86372e02e2d49883f7e
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
# fetch <url> <sha256> <file>: download and verify, or fail the build
RUN printf '#!/bin/sh\nset -e\ncurl -fsSL -o "$3" "$1"\necho "$2  $3" | sha256sum -c -\n' > /usr/local/bin/fetch \
 && chmod +x /usr/local/bin/fetch
RUN set -e; mkdir -p /opt/bin; \
    if [ "$TARGETARCH" = arm64 ]; then \
      foundry_arch=arm64 foundry_sha=$FOUNDRY_SHA256_ARM64 echidna_arch=aarch64 echidna_sha=$ECHIDNA_SHA256_ARM64; \
      z3_asset=arm64-glibc-2.34 z3_sha=$Z3_SHA256_ARM64 cvc5_asset=arm64 cvc5_sha=$CVC5_SHA256_ARM64; \
    else \
      foundry_arch=amd64 foundry_sha=$FOUNDRY_SHA256_AMD64 echidna_arch=x86_64 echidna_sha=$ECHIDNA_SHA256_AMD64; \
      z3_asset=x64-glibc-2.39 z3_sha=$Z3_SHA256_AMD64 cvc5_asset=x86_64 cvc5_sha=$CVC5_SHA256_AMD64; \
    fi; \
    fetch "https://github.com/foundry-rs/foundry/releases/download/$FOUNDRY_VERSION/foundry_${FOUNDRY_VERSION}_linux_$foundry_arch.tar.gz" \
      "$foundry_sha" foundry.tgz; \
    tar -xzf foundry.tgz -C /opt/bin forge cast anvil chisel; \
    fetch "https://github.com/crytic/echidna/releases/download/v$ECHIDNA_VERSION/echidna-$ECHIDNA_VERSION-$echidna_arch-linux.tar.gz" \
      "$echidna_sha" echidna.tgz; \
    mkdir echidna && tar -xzf echidna.tgz -C echidna && cp "$(find echidna -type f -name echidna | head -1)" /opt/bin/; \
    fetch "https://github.com/Z3Prover/z3/releases/download/z3-$Z3_VERSION/z3-$Z3_VERSION-$z3_asset.zip" "$z3_sha" z3.zip; \
    unzip -q z3.zip -d z3 && cp z3/*/bin/z3 /opt/bin/z3; \
    fetch "https://github.com/cvc5/cvc5/releases/download/cvc5-$CVC5_VERSION/cvc5-Linux-$cvc5_asset-static.zip" \
      "$cvc5_sha" cvc5.zip; \
    unzip -q cvc5.zip -d cvc5 && cp cvc5/*/bin/cvc5 /opt/bin/cvc5; \
    chmod +x /opt/bin/*

# ---------------------------------------------------------------------------------------------------------- Final
FROM ${BASE}
# Compilers baked in (no download in CI). Projects on other versions still work: forge and Wake download on demand.
ARG SOLC_VERSIONS="0.8.39"
LABEL org.opencontainers.image.source="https://github.com/renancorreadev/solidity-security-toolbox" \
      org.opencontainers.image.description="Slither, Wake, Foundry, Echidna, Medusa, Halmos and Certora Prover behind one CLI (sec), with Rust and Python"
ENV DEBIAN_FRONTEND=noninteractive
# build-essential, pkg-config and python3-dev: projects can build their own tools here (cargo build, pip packages with
# native extensions) without another image.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl git jq libgmp10 \
      openjdk-21-jre-headless pkg-config python3 python3-dev python3-pip python3-venv \
 && rm -rf /var/lib/apt/lists/*

COPY --from=binaries /opt/bin/ /usr/local/bin/
COPY --from=medusa /opt/bin/medusa /usr/local/bin/medusa
COPY --from=python /opt/venvs/ /opt/venvs/
COPY --from=certora /opt/certora/ /opt/certora/
# Rust: the same pinned toolchain (minimal profile) that builds the Prover. CARGO_HOME is writable, so `cargo install`
# works in CI (root) as well.
COPY --from=certora /opt/rustup/ /opt/rustup/
COPY --from=certora /opt/cargo/ /opt/cargo/
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN ln -s /opt/venvs/slither/bin/slither /opt/venvs/slither/bin/crytic-compile /usr/local/bin/ \
 && if [ -x /opt/venvs/halmos/bin/halmos ]; then ln -s /opt/venvs/halmos/bin/halmos /usr/local/bin/halmos; fi

# GitHub Actions replaces HOME in container jobs, so compilers live outside it: solc for forge and the Prover under
# /opt/svm (`sec` links $HOME/.svm to it), solc for Wake under XDG_DATA_HOME. The Prover runs its helper binaries
# (tac_optimizer) from the CERTORA folder found on PATH.
ENV CERTORA=/opt/certora XDG_DATA_HOME=/opt/xdg SEC_SVM=/opt/svm PATH=/opt/certora:$PATH
COPY sec/ /opt/sec/
# wake_compat.py, not wake.py: a script named wake.py would shadow the wake package it imports.
RUN chmod +x /opt/sec/sec.py /opt/sec/wake_compat.py /opt/sec/certoraRun \
 && ln -s /opt/sec/sec.py /usr/local/bin/sec \
 && ln -s /opt/sec/wake_compat.py /usr/local/bin/wake \
 && ln -s /opt/sec/certoraRun /usr/local/bin/certoraRun
RUN set -e; for v in $SOLC_VERSIONS; do \
      mkdir -p /tmp/p/src && printf 'pragma solidity %s;\ncontract A {}\n' "$v" > /tmp/p/src/A.sol; \
      (cd /tmp/p && HOME=/tmp/solc forge build --use "$v" > /dev/null); \
      wake svm install "$v"; \
    done; \
    mv /tmp/solc/.svm "$SEC_SVM"; \
    for v in $SOLC_VERSIONS; do ln -s "$SEC_SVM/$v/solc-$v" "/usr/local/bin/solc-$v"; done; \
    rm -rf /tmp/p /tmp/solc; chmod -R a+rX /opt
RUN sec versions

WORKDIR /work
ENTRYPOINT ["sec"]
CMD ["--help"]
