import { build } from 'esbuild';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const distDir = resolve('dist');
mkdirSync(distDir, { recursive: true });

await build({
  entryPoints: ['src/worker.js'],
  outfile: 'dist/_worker.js',
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  conditions: ['worker', 'browser'],
  minify: true,
  sourcemap: false,
});

// Enrutar todas las peticiones HTTP al Worker en Cloudflare Pages
writeFileSync(
  resolve(distDir, '_routes.json'),
  JSON.stringify({ version: 1, include: ['/*'], exclude: [] }, null, 2) + '\n'
);

console.log('Cloudflare Pages _worker.js built successfully in dist/');
