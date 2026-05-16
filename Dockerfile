# Stage 1: Builder
FROM rust:1.84-slim AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace files
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/

# Build in release mode with all features
RUN cargo build --release --features yara,feed-fetch,file-watch

# Stage 2: Runtime
FROM debian:bookworm-slim AS runtime

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy the binary from builder
COPY --from=builder /app/target/release/scanner-cli /usr/local/bin/secure-scanner

# Create non-root user
RUN useradd -m -s /bin/bash scanner && \
    chown -R scanner:scanner /app

USER scanner

# Default command
ENTRYPOINT ["secure-scanner"]
CMD ["--help"]

# Stage 3: Development (optional, for local development)
FROM rust:1.84-slim AS dev

WORKDIR /app

# Install development dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    gdb \
    valgrind \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace
COPY . .

# Default to running tests
CMD ["cargo", "test", "--workspace"]
