/**
 * Vite builds the frontend into `dist` with relative asset paths (`base: './'`), no source
 * maps and no inline module-preload polyfill; Vitest runs the component tests in jsdom.
 */
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  base: './',
  plugins: [vue()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    target: 'es2022',
  },
  test: {
    environment: 'jsdom',
    include: ['tests/**/*.test.ts'],
    setupFiles: ['tests/setup.ts'],
    restoreMocks: true,
    // The theme test reads styles.css as text; Vitest empties CSS it does not process.
    css: { include: [/styles\.css/u] },
  },
});
