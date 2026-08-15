# Nexus FHE Coprocessor — Multi-stage build
#
# Build targets:
#   CPU (tfhe-backend):  docker build --target cpu -t nexus-coprocessor .
#   GPU (heongpu):       docker build --target gpu -t nexus-coprocessor-gpu .
#
# The default target is CPU (tfhe-backend) since it has no CUDA dependency.

# ============================================================
# Stage 1: Build (shared)
# ============================================================
FROM rust:1.88-bookworm AS builder

RUN apt-get update && apt-get install -y \
    protobuf-compiler \
    libprotobuf-dev \
    cmake \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy workspace Cargo files for dependency caching
COPY Cargo.toml Cargo.lock ./
COPY crypto/Cargo.toml crypto/Cargo.toml
COPY coprocessor/Cargo.toml coprocessor/Cargo.toml
COPY programs/fhe_settlement/Cargo.toml programs/fhe_settlement/Cargo.toml
COPY programs/fhe_orderbook/Cargo.toml programs/fhe_orderbook/Cargo.toml

# Create dummy source files for dependency caching
RUN mkdir -p crypto/src && echo "pub fn stub() {}" > crypto/src/lib.rs \
    && mkdir -p coprocessor/src && echo "fn main() {}" > coprocessor/src/main.rs \
    && echo "pub fn stub() {}" > coprocessor/src/lib.rs \
    && mkdir -p programs/fhe_settlement/src && echo "pub fn stub() {}" > programs/fhe_settlement/src/lib.rs \
    && mkdir -p programs/fhe_orderbook/src && echo "pub fn stub() {}" > programs/fhe_orderbook/src/lib.rs

# Copy proto file (needed by build.rs)
COPY coprocessor/proto coprocessor/proto
COPY coprocessor/build.rs coprocessor/build.rs

# Build dependencies only (cached layer)
RUN cargo build --release -p fhe-dex-coprocessor --features tfhe-backend 2>/dev/null || true

# Copy actual source code
COPY crypto/ crypto/
COPY coprocessor/ coprocessor/

# Touch to invalidate build cache for our crates
RUN touch crypto/src/lib.rs coprocessor/src/main.rs coprocessor/src/lib.rs

# ============================================================
# Stage 2a: CPU build (tfhe-backend)
# ============================================================
FROM builder AS cpu-builder
RUN cargo build --release -p fhe-dex-coprocessor --features tfhe-backend

# ============================================================
# Stage 3a: CPU runtime
# ============================================================
FROM debian:bookworm-slim AS cpu

RUN apt-get update && apt-get install -y \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

# Install grpc_health_probe for container health checks
RUN apt-get update && apt-get install -y wget && \
    wget -q https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/v0.4.25/grpc_health_probe-linux-amd64 \
    -O /usr/local/bin/grpc_health_probe && \
    chmod +x /usr/local/bin/grpc_health_probe && \
    apt-get purge -y wget && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=cpu-builder /build/target/release/fhe-coprocessor /app/fhe-coprocessor

# Create keys directory
RUN mkdir -p /app/keys

EXPOSE 50051

ENTRYPOINT ["/app/fhe-coprocessor"]

# ============================================================
# Stage 2b: GPU build (HEonGPU — our patched fork)
# ============================================================
FROM nvidia/cuda:12.6.0-devel-ubuntu22.04 AS gpu-builder

# System dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    git \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    libprotobuf-dev \
    libgmp-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Rust 1.88
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.88.0
ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /build

# Step 1: Build our patched HEonGPU fork
COPY HEonGPU/ /build/HEonGPU/
RUN cd /build/HEonGPU && \
    mkdir -p build && cd build && \
    cmake .. -DCMAKE_BUILD_TYPE=Release && \
    make -j$(nproc) && \
    make install && \
    ldconfig

# Step 2: Build the C++ wrapper against installed HEonGPU
COPY coprocessor/src/gpu/heongpu_bfv_wrapper.cpp /build/coprocessor/src/gpu/
COPY coprocessor/scripts/build-wrapper.sh /build/coprocessor/scripts/
RUN cd /build/coprocessor && \
    chmod +x scripts/build-wrapper.sh && \
    scripts/build-wrapper.sh

# Step 3: Build the Rust coprocessor with heongpu feature
# Copy workspace Cargo files for dependency caching
COPY Cargo.toml Cargo.lock /build/
COPY crypto/Cargo.toml /build/crypto/Cargo.toml
COPY coprocessor/Cargo.toml /build/coprocessor/Cargo.toml
COPY programs/fhe_settlement/Cargo.toml /build/programs/fhe_settlement/Cargo.toml
COPY programs/fhe_orderbook/Cargo.toml /build/programs/fhe_orderbook/Cargo.toml

# Create dummy source files for dependency caching
RUN mkdir -p crypto/src && echo "pub fn stub() {}" > crypto/src/lib.rs \
    && mkdir -p coprocessor/src && echo "fn main() {}" > coprocessor/src/main.rs \
    && echo "pub fn stub() {}" > coprocessor/src/lib.rs \
    && mkdir -p programs/fhe_settlement/src && echo "pub fn stub() {}" > programs/fhe_settlement/src/lib.rs \
    && mkdir -p programs/fhe_orderbook/src && echo "pub fn stub() {}" > programs/fhe_orderbook/src/lib.rs

# Copy proto file (needed by build.rs)
COPY coprocessor/proto /build/coprocessor/proto
COPY coprocessor/build.rs /build/coprocessor/build.rs

# Build dependencies only (cached layer)
RUN cargo build --release -p fhe-dex-coprocessor --features heongpu 2>/dev/null || true

# Copy actual source code
COPY crypto/ /build/crypto/
COPY coprocessor/ /build/coprocessor/

# Touch to invalidate build cache for our crates
RUN touch crypto/src/lib.rs coprocessor/src/main.rs coprocessor/src/lib.rs

# Build final binary
RUN cargo build --release -p fhe-dex-coprocessor --features heongpu

# ============================================================
# Stage 3b: GPU runtime
# ============================================================
FROM nvidia/cuda:12.6.0-runtime-ubuntu22.04 AS gpu

RUN apt-get update && apt-get install -y \
    ca-certificates \
    libssl3 \
    libgmp10 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy HEonGPU shared libraries
COPY --from=gpu-builder /usr/local/lib/libheongpu* /usr/local/lib/
COPY --from=gpu-builder /usr/local/lib/libgpuntt* /usr/local/lib/
RUN ldconfig

# Copy our C++ wrapper library
COPY --from=gpu-builder /usr/local/lib/libheongpu_bfv_wrapper.so /usr/local/lib/
RUN ldconfig

# Copy the Rust binary
COPY --from=gpu-builder /build/target/release/fhe-coprocessor /app/fhe-coprocessor

# Create keys directory
RUN mkdir -p /app/keys

# gRPC (50051) + HTTP (3000)
EXPOSE 50051 3000

ENTRYPOINT ["/app/fhe-coprocessor"]
