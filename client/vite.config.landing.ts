import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

// Stub out workspace packages the landing page doesn't need.
// Vite scans all HTML in the root (including index.html) and chases imports
// into the SDK → @fhe-dex/tfhe-wasm which doesn't exist locally.
function stubExternals(): Plugin {
  const stubs = ['@fhe-dex/tfhe-wasm', '@nexus/sdk'];
  return {
    name: 'stub-externals',
    enforce: 'pre',
    resolveId(id) {
      if (stubs.some((s) => id === s || id.startsWith(s + '/'))) {
        return '\0stub:' + id;
      }
    },
    load(id) {
      if (id.startsWith('\0stub:')) {
        // Return a proxy that satisfies any named import
        return `export default new Proxy({}, { get: () => () => {} });`;
      }
    },
  };
}

// Rewrite / → /landing.html so the dev server serves the landing page
function serveLandingHtml(): Plugin {
  return {
    name: 'serve-landing-html',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (req.url === '/' || req.url === '/index.html') {
          req.url = '/landing.html';
        } else if (req.url === '/fhe' || req.url === '/fhe/') {
          req.url = '/fhe.html';
        }
        next();
      });
    },
  };
}

export default defineConfig({
  plugins: [stubExternals(), serveLandingHtml(), react()],
  root: path.resolve(__dirname),
  base: '/vantacube/',
  build: {
    outDir: 'dist-landing',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        landing: path.resolve(__dirname, 'landing.html'),
        fhe: path.resolve(__dirname, 'fhe.html'),
      },
    },
  },
  optimizeDeps: {
    exclude: ['@fhe-dex/tfhe-wasm'],
  },
  resolve: {
    alias: {
      'react': path.resolve(__dirname, 'node_modules/react'),
      'react-dom': path.resolve(__dirname, 'node_modules/react-dom'),
      'react/jsx-runtime': path.resolve(__dirname, 'node_modules/react/jsx-runtime'),
      'react/jsx-dev-runtime': path.resolve(__dirname, 'node_modules/react/jsx-dev-runtime'),
      'react-dom/client': path.resolve(__dirname, 'node_modules/react-dom/client'),
    },
    dedupe: ['react', 'react-dom'],
  },
});
