#!/bin/bash
# Deploy FHE DEX Coprocessor to Lambda Labs GPU Server
#
# Prerequisites on the Lambda server:
# - Ubuntu 20.04/22.04
# - NVIDIA drivers (pre-installed on Lambda)
# - CUDA 11.x or 12.x (pre-installed on Lambda)
#
# Usage:
#   ./deploy-gpu.sh <lambda-server-ip> [ssh-key-path]
#
# Example:
#   ./deploy-gpu.sh 192.168.1.100 ~/.ssh/lambda_key

set -e

SERVER_IP="${1:-}"
SSH_KEY="${2:-~/.ssh/id_rsa}"

if [ -z "$SERVER_IP" ]; then
    echo "Usage: $0 <server-ip> [ssh-key-path]"
    echo "Example: $0 192.168.1.100 ~/.ssh/lambda_key"
    exit 1
fi

SSH_OPTS="-o StrictHostKeyChecking=no -i $SSH_KEY"
SSH_CMD="ssh $SSH_OPTS ubuntu@$SERVER_IP"
SCP_CMD="scp $SSH_OPTS"

echo "=========================================="
echo "FHE DEX Coprocessor GPU Deployment"
echo "=========================================="
echo "Server: $SERVER_IP"
echo ""

# Step 1: Check server connectivity
echo "[1/7] Checking server connectivity..."
$SSH_CMD "echo 'Connected to server'" || {
    echo "ERROR: Cannot connect to server. Check IP and SSH key."
    exit 1
}

# Step 2: Check CUDA availability
echo "[2/7] Checking CUDA installation..."
$SSH_CMD "nvidia-smi && nvcc --version" || {
    echo "ERROR: CUDA not found. Install CUDA toolkit first."
    exit 1
}

# Step 3: Install dependencies
echo "[3/7] Installing system dependencies..."
$SSH_CMD << 'ENDSSH'
set -e
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    cmake \
    git \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    libprotobuf-dev

# Install Rust if not present
if ! command -v rustc &> /dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source ~/.cargo/env
fi

echo "Dependencies installed."
ENDSSH

# Step 4: Build patched HEonGPU fork (included in project tree)
echo "[4/7] Building HEonGPU (patched fork)..."
$SSH_CMD << 'ENDSSH'
set -e
cd ~/fhe-dex/HEonGPU

echo "Building patched HEonGPU fork (upstream: $(cat UPSTREAM_COMMIT 2>/dev/null || echo 'unknown'))..."

# Build HEonGPU from our local patched fork
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
sudo make install
sudo ldconfig

echo "HEonGPU (patched fork) installed."
ENDSSH

# Step 5: Copy project files
echo "[5/7] Copying project files..."
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# Create tarball of project (excluding target directory and HEonGPU build artifacts)
cd "$PROJECT_DIR/.."
tar --exclude='target' --exclude='node_modules' --exclude='.git' \
    --exclude='HEonGPU/build' \
    -czf /tmp/fhe-dex.tar.gz fhe-dex/

$SCP_CMD /tmp/fhe-dex.tar.gz ubuntu@$SERVER_IP:~/

$SSH_CMD << 'ENDSSH'
set -e
cd ~
rm -rf fhe-dex
tar -xzf fhe-dex.tar.gz
rm fhe-dex.tar.gz
echo "Project files copied."
ENDSSH

# Step 6: Build the C++ wrapper
echo "[6/7] Building HEonGPU wrapper..."
$SSH_CMD << 'ENDSSH'
set -e
cd ~/fhe-dex/coprocessor

# Build the C++ wrapper
./scripts/build-wrapper.sh

echo "Wrapper built."
ENDSSH

# Step 7: Build the Rust coprocessor
echo "[7/7] Building coprocessor with HEonGPU..."
$SSH_CMD << 'ENDSSH'
set -e
source ~/.cargo/env
cd ~/fhe-dex/coprocessor

# Build with heongpu feature
cargo build --features heongpu --release

echo ""
echo "=========================================="
echo "Build complete!"
echo "=========================================="
echo ""
echo "To run the coprocessor:"
echo "  cd ~/fhe-dex/coprocessor"
echo "  cargo run --features heongpu --release"
echo ""
echo "To run tests:"
echo "  cargo test --features heongpu --release"
ENDSSH

echo ""
echo "=========================================="
echo "Deployment complete!"
echo "=========================================="
echo ""
echo "SSH into the server:"
echo "  ssh -i $SSH_KEY ubuntu@$SERVER_IP"
echo ""
echo "Then run:"
echo "  cd ~/fhe-dex/coprocessor"
echo "  cargo run --features heongpu --release"
