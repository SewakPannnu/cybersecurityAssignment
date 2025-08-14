FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata

# Set working directory
WORKDIR /app

# Copy go mod files and vendor directory
COPY go.mod go.sum ./
COPY vendor/ ./vendor/

# Copy source code
COPY . .

# Build all services using vendor directory
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -a -installsuffix cgo -o api-gateway ./source/api-gateway
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -a -installsuffix cgo -o csv-loader ./source/csv_loader
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -a -installsuffix cgo -o log-ingestor ./source/services/LogIngestor
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -a -installsuffix cgo -o threat-analyzer ./source/services/ThreatAnalyzer

# Stage 2: Runtime stage with Ubuntu
FROM ubuntu:22.04 AS runtime

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    wget \
    curl \
    ca-certificates \
    supervisor \
    && rm -rf /var/lib/apt/lists/*

# Download and install NATS
ENV NATS_VERSION=2.10.0
RUN wget https://github.com/nats-io/nats-server/releases/download/v${NATS_VERSION}/nats-server-v${NATS_VERSION}-linux-amd64.tar.gz \
    && tar -xzf nats-server-v${NATS_VERSION}-linux-amd64.tar.gz \
    && mv nats-server-v${NATS_VERSION}-linux-amd64/nats-server /usr/local/bin/ \
    && rm -rf nats-server-v${NATS_VERSION}-linux-amd64*

# Create application directory
WORKDIR /app

# Copy built binaries from builder stage
COPY --from=builder /app/api-gateway /app/
COPY --from=builder /app/csv-loader /app/
COPY --from=builder /app/log-ingestor /app/
COPY --from=builder /app/threat-analyzer /app/

# Copy configuration files
COPY conf/nats-server.conf /etc/nats/nats.conf
COPY conf/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# Copy CSV data
COPY source/csv_loader/raw_logs_input[75].csv /app/

# Create necessary directories
RUN mkdir -p /var/log/supervisor /var/run/supervisor /var/jetstream

# Make binaries executable
RUN chmod +x /app/api-gateway /app/csv-loader /app/log-ingestor /app/threat-analyzer

# Expose ports
EXPOSE 8080 4222 8222

# Start supervisor to manage all services
CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/conf.d/supervisord.conf"]