#!/bin/bash
# Build script for BFV WASM module
# Produces both web and bundler targets

set -e

echo "Building BFV WASM module..."

# Check for wasm-pack
if ! command -v wasm-pack &> /dev/null; then
    echo "wasm-pack not found. Installing..."
    cargo install wasm-pack
fi

# Build for web target (ESM modules for browsers)
echo "Building for web target..."
wasm-pack build --target web --out-dir pkg-web --release

# Build for bundler target (for webpack/vite)
echo "Building for bundler target..."
wasm-pack build --target bundler --out-dir pkg --release

# Create package.json for npm publishing
cat > pkg/package.json << 'EOF'
{
  "name": "@fhe-dex/bfv-wasm",
  "version": "0.1.0",
  "description": "BFV client-side encryption for FHE DEX",
  "main": "fhe_dex_bfv_wasm.js",
  "types": "fhe_dex_bfv_wasm.d.ts",
  "files": [
    "fhe_dex_bfv_wasm_bg.wasm",
    "fhe_dex_bfv_wasm_bg.wasm.d.ts",
    "fhe_dex_bfv_wasm.js",
    "fhe_dex_bfv_wasm.d.ts"
  ],
  "sideEffects": [
    "./snippets/*"
  ],
  "keywords": [
    "fhe",
    "bfv",
    "encryption",
    "wasm",
    "dex"
  ],
  "license": "MIT"
}
EOF

echo "Build complete!"
echo "  - Web build: pkg-web/"
echo "  - Bundler build: pkg/"
