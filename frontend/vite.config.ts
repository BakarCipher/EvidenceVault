import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
export default defineConfig({plugins:[react(),tailwindcss()],server:{proxy:{'/api':'http://127.0.0.1:8011'}},build:{rollupOptions:{output:{manualChunks:{charts:['recharts'],motion:['motion/react'],framework:['react','react-dom','react-router-dom']}}}}});
