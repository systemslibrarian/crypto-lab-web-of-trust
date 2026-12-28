import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-web-of-trust/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'web-of-trust-python-kit.zip', prefix: 'web-of-trust-python-kit' }),
  ],
  // Pin the preview port. Without this, `vite preview` binds its default 4173 —
  // a port a dozen labs in this fleet shared — so this lab could still squat on
  // a sibling's harness even after its own scripts moved off 4173. It also keeps
  // scripts/smoke.mjs honest: it tells you to reach it with `npm run preview`
  // and then connects to this port.
  preview: { port: 4334, strictPort: true },
});
