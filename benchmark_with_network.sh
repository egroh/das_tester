#!/bin/bash

# Default configuration (adjustable via environment variables)
VERIFIER_PORT=${VERIFIER_PORT:-8080}   # Verifier listens here, prover connects here
VERIFIER_ADDR=${VERIFIER_ADDR:-127.0.0.1}  # Common address for both

SCHEMES=(STIRDASScheme FRIDASScheme KZG4844ICICLE KZG4844Rust)  # List of DAS schemes

# Log files
PROVER_LOG="prover.log"
VERIFIER_LOG="verifier.log"

# Check if a process is running on a given port
wait_for_port() {
    local port=$1
    local name=$2
    echo "Waiting for $name to start on port $port..."
    while ! nc -z "$VERIFIER_ADDR" "$port"; do
        sleep 0.5
    done
    echo "$name is up and running."
}

# Kill both processes if they're still running
cleanup() {
    echo "Stopping verifier and prover..."
    [[ -n "$VERIFIER_PID" ]] && kill "$VERIFIER_PID" 2>/dev/null && echo "Verifier stopped."
    [[ -n "$PROVER_PID" ]] && kill "$PROVER_PID" 2>/dev/null && echo "Prover stopped."
}

# Cleanup on script exit (Ctrl+C, etc.)
trap cleanup EXIT

for SCHEME in "${SCHEMES[@]}"; do
    echo -e "\n========================================="
    echo "Running scheme: $SCHEME"

    echo "Starting Verifier on $VERIFIER_ADDR:$VERIFIER_PORT (scheme=$SCHEME)"
    RUSTFLAGS="-Awarnings" cargo run --release --bin verifier_network \
        -- --address "$VERIFIER_ADDR:$VERIFIER_PORT" --scheme "$SCHEME" 2>&1 | tee "$VERIFIER_LOG" &
    VERIFIER_PID=$!

    # Wait for verifier to open its port
    wait_for_port "$VERIFIER_PORT" "Verifier"
    sleep 1

    echo "Starting Prover connecting to $VERIFIER_ADDR:$VERIFIER_PORT (scheme=$SCHEME)"
    RUSTFLAGS="-Awarnings" cargo run --release --bin prover_network \
        -- --address "$VERIFIER_ADDR:$VERIFIER_PORT" --scheme "$SCHEME" 2>&1 | tee "$PROVER_LOG" &
    PROVER_PID=$!

    echo "Monitoring processes..."

    # Loop until both processes have exited
    while [[ -n "$VERIFIER_PID" || -n "$PROVER_PID" ]]; do
        # Check Verifier status
        if [[ -n "$VERIFIER_PID" ]]; then
            if ! kill -0 "$VERIFIER_PID" 2>/dev/null; then
                # Verifier has exited; wait on it to get exit code
                wait "$VERIFIER_PID"
                code=$?
                VERIFIER_PID=""
                if [[ $code -ne 0 ]]; then
                    echo "❌ Verifier exited with code $code. Aborting..." | tee -a "$VERIFIER_LOG"
                    exit 1
                else
                    echo "✅ Verifier exited normally."
                fi
            fi
        fi

        # Check Prover status
        if [[ -n "$PROVER_PID" ]]; then
            if ! kill -0 "$PROVER_PID" 2>/dev/null; then
                # Prover has exited; wait on it to get exit code
                wait "$PROVER_PID"
                code=$?
                PROVER_PID=""
                if [[ $code -ne 0 ]]; then
                    echo "❌ Prover exited with code $code. Aborting..." | tee -a "$PROVER_LOG"
                    exit 1
                else
                    echo "✅ Prover exited normally."
                fi
            fi
        fi

        # If both are still alive, wait a moment
        sleep 1
    done

    echo "✅ Scheme $SCHEME completed successfully."
    sleep 2

done

echo "✅ All schemes executed successfully."
