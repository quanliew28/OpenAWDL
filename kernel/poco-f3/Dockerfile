# Build environment for the Poco F3 (alioth) PixelOS kernel.
# Native arm64 (Apple silicon Docker); the kernel tree needs a case-sensitive
# filesystem, so it lives in a Docker volume, not on the macOS host.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        bc bison flex make git ca-certificates python3 cpio kmod perl \
        libssl-dev libelf-dev xz-utils gzip lz4 \
        clang-19 lld-19 llvm-19 \
        binutils-aarch64-linux-gnu binutils-arm-linux-gnueabi \
    && rm -rf /var/lib/apt/lists/*
ENV PATH=/usr/lib/llvm-19/bin:$PATH
WORKDIR /src/k
