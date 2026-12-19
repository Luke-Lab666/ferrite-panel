import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import tailwindcss from '@tailwindcss/vite'

// 开发时把 /api 代理到本机 panel（默认 127.0.0.1:8080）
export default defineConfig({
  plugins: [tailwindcss(), svelte()],
  server: {
    proxy: { '/api': 'http://127.0.0.1:8080' },
  },
})
