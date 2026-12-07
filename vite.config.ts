import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { createLabViteConfig } from '@c2pig/lab-shell/vite';

export default defineConfig(
  createLabViteConfig({
    slug: 'sase-data-secops',
    localDevPort: 5187,
    plugins: [react()]
  })
);
