import { defineConfig, type Plugin, type UserConfig } from 'vite';

// `npm run dev` forwards /api (with the events WebSocket) and /ws to a running mtsm, MTSM_URL
// (default http://127.0.0.1:5580). mtsm refuses requests whose Origin is another site; through
// this proxy the browser's origin is localhost, so the forwarded request carries mtsm's own
// origin, as it would when mtsm serves the UI itself.
// `npm run dev:mock` (mode "mock") answers /api from mock/mock.mjs instead, without mtsm.
const target = process.env.MTSM_URL ?? 'http://127.0.0.1:5580';
const targetOrigin = new URL(target).origin;
type ProxyServer = { on(event: string, fn: (req: { setHeader(name: string, value: string): void }) => void): void };
const sameOrigin = (proxy: ProxyServer) => {
  proxy.on('proxyReq', (req) => req.setHeader('origin', targetOrigin));
  proxy.on('proxyReqWs', (req) => req.setHeader('origin', targetOrigin));
};
const proxy = {
  '/api': { target, ws: true, changeOrigin: true, configure: sameOrigin },
  '/ws': { target, ws: true, changeOrigin: true, configure: sameOrigin },
};

export default defineConfig(async ({ mode }): Promise<UserConfig> => {
  const plugins: Plugin[] = [];
  if (mode === 'mock') {
    const { mtsmMock } = await import('./mock/mock.mjs');
    plugins.push(mtsmMock());
  }
  return {
    plugins,
    esbuild: { jsx: 'automatic', jsxImportSource: 'preact', legalComments: 'none' },
    build: {
      target: 'es2020',
      outDir: 'dist',
      assetsDir: 'assets',
      emptyOutDir: true,
      modulePreload: { polyfill: false },
      reportCompressedSize: false,
      sourcemap: false,
      chunkSizeWarningLimit: 200,
    },
    server: { port: 5173, proxy: mode === 'mock' ? undefined : proxy },
    preview: { port: 4173, proxy },
  };
});
