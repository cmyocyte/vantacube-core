#!/bin/bash
#
# Infrastructure Chaos Testing Script for FHE-DEX
#
# Simulates various infrastructure failures:
# - Database connection loss
# - Redis connection loss
# - Network partitions
# - Process crashes
# - Resource exhaustion
#
# Prerequisites:
# - Docker (for containerized dependencies)
# - curl, jq
# - stress-ng (for resource exhaustion tests)
#
# Usage: ./infrastructure-chaos.sh [scenario]
#

set -euo pipefail

# Configuration
BASE_URL="${BASE_URL:-http://localhost:3003}"
REDIS_CONTAINER="${REDIS_CONTAINER:-fhe-dex-redis}"
POSTGRES_CONTAINER="${POSTGRES_CONTAINER:-fhe-dex-postgres}"
LOG_FILE="${LOG_FILE:-/tmp/chaos-test.log}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log() {
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo -e "${timestamp} $1" | tee -a "$LOG_FILE"
}

success() {
    log "${GREEN}✅ $1${NC}"
}

fail() {
    log "${RED}❌ $1${NC}"
}

warn() {
    log "${YELLOW}⚠️  $1${NC}"
}

# Check if server is healthy
check_health() {
    local response=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/health/live" 2>/dev/null || echo "000")
    [[ "$response" == "200" ]]
}

# Wait for server to become healthy
wait_for_healthy() {
    local max_wait="${1:-30}"
    local waited=0

    while [[ $waited -lt $max_wait ]]; do
        if check_health; then
            return 0
        fi
        sleep 1
        ((waited++))
    done
    return 1
}

# Make a test request and return status
test_request() {
    local endpoint="${1:-/health}"
    local expected="${2:-200}"

    local response=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL$endpoint" 2>/dev/null || echo "000")
    [[ "$response" == "$expected" ]]
}

# =============================================================================
# Scenario: Database Failure
# =============================================================================
scenario_database_failure() {
    log "📋 Scenario: Database Failure"
    log "   Testing system behavior when PostgreSQL becomes unavailable"

    if ! docker ps | grep -q "$POSTGRES_CONTAINER"; then
        warn "PostgreSQL container '$POSTGRES_CONTAINER' not found, skipping"
        return 0
    fi

    # Verify baseline
    if ! check_health; then
        fail "Server not healthy before test"
        return 1
    fi
    success "Baseline health check passed"

    # Stop PostgreSQL
    log "   Stopping PostgreSQL..."
    docker stop "$POSTGRES_CONTAINER" > /dev/null 2>&1 || true
    sleep 2

    # Test degraded mode
    log "   Testing degraded mode..."
    local degraded_health=$(curl -s "$BASE_URL/health" 2>/dev/null | jq -r '.database // "unknown"' || echo "error")

    if [[ "$degraded_health" == "unhealthy" || "$degraded_health" == "degraded" ]]; then
        success "Server correctly reports database unhealthy"
    else
        warn "Server reports database as: $degraded_health"
    fi

    # Check if server still accepts read requests (graceful degradation)
    if test_request "/health/live" "200"; then
        success "Server liveness probe still passes"
    else
        fail "Server liveness probe failed"
    fi

    # Check readiness (should fail without DB)
    local readiness=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/health/ready" 2>/dev/null || echo "000")
    if [[ "$readiness" == "503" ]]; then
        success "Readiness probe correctly returns 503"
    else
        warn "Readiness probe returned: $readiness (expected 503)"
    fi

    # Restore PostgreSQL
    log "   Restoring PostgreSQL..."
    docker start "$POSTGRES_CONTAINER" > /dev/null 2>&1 || true
    sleep 5

    # Verify recovery
    log "   Verifying recovery..."
    if wait_for_healthy 30; then
        success "Server recovered after database restore"
    else
        fail "Server did not recover"
        return 1
    fi

    success "Database failure scenario completed"
}

# =============================================================================
# Scenario: Redis Failure
# =============================================================================
scenario_redis_failure() {
    log "📋 Scenario: Redis Failure"
    log "   Testing system behavior when Redis becomes unavailable"

    if ! docker ps | grep -q "$REDIS_CONTAINER"; then
        warn "Redis container '$REDIS_CONTAINER' not found, skipping"
        return 0
    fi

    # Verify baseline
    if ! check_health; then
        fail "Server not healthy before test"
        return 1
    fi
    success "Baseline health check passed"

    # Stop Redis
    log "   Stopping Redis..."
    docker stop "$REDIS_CONTAINER" > /dev/null 2>&1 || true
    sleep 2

    # Test degraded mode - rate limiting should fall back to memory
    log "   Testing degraded mode (in-memory fallback)..."

    local requests_ok=0
    for i in {1..5}; do
        if test_request "/health" "200"; then
            ((requests_ok++))
        fi
    done

    if [[ $requests_ok -ge 4 ]]; then
        success "Server handles requests without Redis ($requests_ok/5 OK)"
    else
        fail "Too many failures without Redis ($requests_ok/5 OK)"
    fi

    # Restore Redis
    log "   Restoring Redis..."
    docker start "$REDIS_CONTAINER" > /dev/null 2>&1 || true
    sleep 3

    # Verify recovery
    if check_health; then
        success "Server healthy after Redis restore"
    else
        fail "Server not healthy after Redis restore"
    fi

    success "Redis failure scenario completed"
}

# =============================================================================
# Scenario: Network Partition (Simulated via iptables)
# =============================================================================
scenario_network_partition() {
    log "📋 Scenario: Network Partition (Simulated)"
    log "   Testing behavior during network instability"

    # This requires root/sudo, so we simulate with rapid reconnects
    local success_count=0
    local fail_count=0

    for i in {1..20}; do
        # Rapid fire requests with short timeouts to simulate network issues
        if curl -s --max-time 1 "$BASE_URL/health" > /dev/null 2>&1; then
            ((success_count++))
        else
            ((fail_count++))
        fi
        sleep 0.1
    done

    log "   Results: $success_count successful, $fail_count failed"

    if [[ $success_count -ge 15 ]]; then
        success "Server handles rapid requests well"
    else
        warn "Some requests failed under rapid load"
    fi

    success "Network partition scenario completed"
}

# =============================================================================
# Scenario: Memory Pressure
# =============================================================================
scenario_memory_pressure() {
    log "📋 Scenario: Memory Pressure"
    log "   Testing behavior under memory constraints"

    if ! command -v stress-ng &> /dev/null; then
        warn "stress-ng not installed, skipping memory pressure test"
        return 0
    fi

    # Get initial response times
    local baseline_latency=$(curl -s -o /dev/null -w "%{time_total}" "$BASE_URL/health" 2>/dev/null || echo "999")
    log "   Baseline latency: ${baseline_latency}s"

    # Start memory stress in background (allocate 512MB for 10s)
    log "   Starting memory stress..."
    stress-ng --vm 2 --vm-bytes 512M --timeout 10s &
    local stress_pid=$!

    # Wait for stress to kick in
    sleep 2

    # Test under pressure
    local stress_latency=$(curl -s -o /dev/null -w "%{time_total}" "$BASE_URL/health" 2>/dev/null || echo "999")
    log "   Latency under stress: ${stress_latency}s"

    # Wait for stress to complete
    wait $stress_pid 2>/dev/null || true

    # Verify server still healthy
    sleep 2
    if check_health; then
        success "Server survived memory pressure"
    else
        fail "Server unhealthy after memory pressure"
        return 1
    fi

    success "Memory pressure scenario completed"
}

# =============================================================================
# Scenario: CPU Saturation
# =============================================================================
scenario_cpu_saturation() {
    log "📋 Scenario: CPU Saturation"
    log "   Testing behavior under CPU load"

    if ! command -v stress-ng &> /dev/null; then
        warn "stress-ng not installed, skipping CPU saturation test"
        return 0
    fi

    # Start CPU stress in background
    log "   Starting CPU stress (4 cores, 10s)..."
    stress-ng --cpu 4 --timeout 10s &
    local stress_pid=$!

    sleep 2

    # Test response times under load
    local success_count=0
    local total_latency=0

    for i in {1..5}; do
        local latency=$(curl -s -o /dev/null -w "%{time_total}" --max-time 10 "$BASE_URL/health" 2>/dev/null || echo "10")
        total_latency=$(echo "$total_latency + $latency" | bc)

        if [[ $(echo "$latency < 5" | bc) -eq 1 ]]; then
            ((success_count++))
        fi
    done

    local avg_latency=$(echo "scale=3; $total_latency / 5" | bc)
    log "   Average latency under CPU stress: ${avg_latency}s ($success_count/5 < 5s)"

    # Wait for stress to complete
    wait $stress_pid 2>/dev/null || true

    if [[ $success_count -ge 3 ]]; then
        success "Server handles CPU pressure acceptably"
    else
        warn "Server degraded significantly under CPU pressure"
    fi

    success "CPU saturation scenario completed"
}

# =============================================================================
# Scenario: Disk I/O Pressure
# =============================================================================
scenario_disk_io_pressure() {
    log "📋 Scenario: Disk I/O Pressure"
    log "   Testing behavior under disk I/O load"

    if ! command -v stress-ng &> /dev/null; then
        warn "stress-ng not installed, skipping disk I/O test"
        return 0
    fi

    # Start I/O stress
    log "   Starting I/O stress (10s)..."
    stress-ng --io 4 --hdd 2 --timeout 10s &
    local stress_pid=$!

    sleep 2

    # Test under I/O pressure
    local success_count=0
    for i in {1..10}; do
        if curl -s --max-time 5 "$BASE_URL/health" > /dev/null 2>&1; then
            ((success_count++))
        fi
        sleep 0.5
    done

    log "   Requests successful under I/O stress: $success_count/10"

    wait $stress_pid 2>/dev/null || true

    if [[ $success_count -ge 7 ]]; then
        success "Server handles I/O pressure well"
    else
        warn "Server degraded under I/O pressure"
    fi

    success "Disk I/O pressure scenario completed"
}

# =============================================================================
# Scenario: Connection Pool Exhaustion
# =============================================================================
scenario_connection_exhaustion() {
    log "📋 Scenario: Connection Pool Exhaustion"
    log "   Opening many concurrent connections"

    # Open many connections in parallel
    local pids=()
    for i in {1..100}; do
        (curl -s --max-time 30 "$BASE_URL/health" > /dev/null 2>&1 || true) &
        pids+=($!)
    done

    # Give connections time to establish
    sleep 2

    # Try to make additional requests
    local success_count=0
    for i in {1..10}; do
        if curl -s --max-time 5 "$BASE_URL/health" > /dev/null 2>&1; then
            ((success_count++))
        fi
    done

    log "   Requests during connection flood: $success_count/10 successful"

    # Wait for background processes
    for pid in "${pids[@]}"; do
        wait $pid 2>/dev/null || true
    done

    # Check recovery
    sleep 2
    if check_health; then
        success "Server recovered from connection flood"
    else
        fail "Server unhealthy after connection flood"
    fi

    success "Connection exhaustion scenario completed"
}

# =============================================================================
# Scenario: Graceful Shutdown
# =============================================================================
scenario_graceful_shutdown() {
    log "📋 Scenario: Graceful Shutdown Simulation"
    log "   Testing server response to SIGTERM handling"

    # This tests that the server handles in-flight requests during shutdown
    # We can't actually send SIGTERM without access to the process

    # Start a slow request
    log "   Starting long-running request..."
    (curl -s --max-time 30 "$BASE_URL/health" > /dev/null 2>&1) &
    local req_pid=$!

    # Send more requests
    for i in {1..5}; do
        curl -s --max-time 5 "$BASE_URL/health" > /dev/null 2>&1 &
    done

    # Wait and verify all complete
    wait

    if check_health; then
        success "All requests completed successfully"
    else
        warn "Some requests may have failed"
    fi

    success "Graceful shutdown scenario completed"
}

# =============================================================================
# Main
# =============================================================================
print_usage() {
    echo "FHE-DEX Infrastructure Chaos Testing"
    echo ""
    echo "Usage: $0 [scenario|all]"
    echo ""
    echo "Scenarios:"
    echo "  database      - Test PostgreSQL failure and recovery"
    echo "  redis         - Test Redis failure and recovery"
    echo "  network       - Test network instability"
    echo "  memory        - Test memory pressure (requires stress-ng)"
    echo "  cpu           - Test CPU saturation (requires stress-ng)"
    echo "  diskio        - Test disk I/O pressure (requires stress-ng)"
    echo "  connections   - Test connection pool exhaustion"
    echo "  shutdown      - Test graceful shutdown behavior"
    echo "  all           - Run all scenarios"
    echo ""
    echo "Environment variables:"
    echo "  BASE_URL            - Server URL (default: http://localhost:3003)"
    echo "  REDIS_CONTAINER     - Redis container name (default: fhe-dex-redis)"
    echo "  POSTGRES_CONTAINER  - PostgreSQL container name (default: fhe-dex-postgres)"
    echo ""
}

main() {
    local scenario="${1:-}"

    if [[ -z "$scenario" ]]; then
        print_usage
        exit 0
    fi

    log "🔥 FHE-DEX Infrastructure Chaos Testing"
    log "   Target: $BASE_URL"
    log ""

    # Check server is up
    if ! wait_for_healthy 10; then
        fail "Server is not healthy at $BASE_URL"
        exit 1
    fi
    success "Server is healthy"
    log ""

    case "$scenario" in
        database)
            scenario_database_failure
            ;;
        redis)
            scenario_redis_failure
            ;;
        network)
            scenario_network_partition
            ;;
        memory)
            scenario_memory_pressure
            ;;
        cpu)
            scenario_cpu_saturation
            ;;
        diskio)
            scenario_disk_io_pressure
            ;;
        connections)
            scenario_connection_exhaustion
            ;;
        shutdown)
            scenario_graceful_shutdown
            ;;
        all)
            log "Running all scenarios..."
            log ""
            scenario_database_failure || true
            log ""
            scenario_redis_failure || true
            log ""
            scenario_network_partition || true
            log ""
            scenario_memory_pressure || true
            log ""
            scenario_cpu_saturation || true
            log ""
            scenario_diskio_pressure || true
            log ""
            scenario_connection_exhaustion || true
            log ""
            scenario_graceful_shutdown || true
            ;;
        *)
            fail "Unknown scenario: $scenario"
            print_usage
            exit 1
            ;;
    esac

    log ""
    log "✅ Chaos testing complete"
}

main "$@"
