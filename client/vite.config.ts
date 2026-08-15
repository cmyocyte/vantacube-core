import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { nodePolyfills } from 'vite-plugin-node-polyfills';
import path from 'path';

export default defineConfig({
  plugins: [
    react(),
    nodePolyfills({
      include: ['buffer', 'stream', 'crypto', 'util', 'process'],
      globals: {
        Buffer: true,
        global: true,
        process: true,
      },
      protocolImports: true,
    }),
  ],
  define: {
    'process.env': {},
    global: 'globalThis',
  },
  resolve: {
    alias: {
      buffer: 'buffer',
      'vite-plugin-node-polyfills/shims/buffer': path.resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/buffer'),
      'vite-plugin-node-polyfills/shims/global': path.resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/global'),
      'vite-plugin-node-polyfills/shims/process': path.resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/process'),
      stream: 'stream-browserify',
      // Force ALL React imports to use the same instance (fixes pnpm monorepo duplicate React)
      'react': path.resolve(__dirname, 'node_modules/react'),
      'react-dom': path.resolve(__dirname, 'node_modules/react-dom'),
      'react/jsx-runtime': path.resolve(__dirname, 'node_modules/react/jsx-runtime'),
      'react/jsx-dev-runtime': path.resolve(__dirname, 'node_modules/react/jsx-dev-runtime'),
      'react-dom/client': path.resolve(__dirname, 'node_modules/react-dom/client'),
      // Stub out TFHE WASM (not used — BFV is the production backend)
      '@fhe-dex/tfhe-wasm': path.resolve(__dirname, 'src/stubs/wasm-stub.ts'),
      // @fhe-dex/bfv-wasm resolves via pnpm workspace → bfv-wasm/pkg/ (web target build)
    },
    dedupe: ['react', 'react-dom', 'react/jsx-runtime', 'react/jsx-dev-runtime', 'wagmi', '@tanstack/react-query', 'viem', '@rainbow-me/rainbowkit'],
  },
  build: {
    commonjsOptions: {
      transformMixedEsModules: true,
    },
  },
  optimizeDeps: {
    exclude: ['@fhe-dex/bfv-wasm'],
    include: ['buffer', 'stream-browserify', 'wagmi', '@tanstack/react-query', 'viem', '@rainbow-me/rainbowkit'],
    esbuildOptions: {
      define: {
        global: 'globalThis',
      },
    },
  },
});
