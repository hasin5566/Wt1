import 'dotenv/config';
import fs from 'node:fs';
import express from 'express';
import path from 'node:path';
import { createApp } from './server/app.ts';
import type { LocalSecurityLab } from './server/lab.ts';
import { validateProductionEnv } from './server/security.ts';
import type { PersistentStore } from './server/store.ts';

const PORT = Number.parseInt(process.env.PORT || '3000', 10) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

async function startServer() {
  if (isProduction) {
    const envCheck = validateProductionEnv(process.env);
    if (!envCheck.ok) {
      console.error('Refusing to start in production mode due to missing or weak security configuration:');
      for (const err of envCheck.errors) {
        console.error(` - ${err}`);
      }
      process.exit(1);
    }
  }

  const app = createApp({ isProduction });
  const store = app.locals.store as PersistentStore | undefined;
  const lab = app.locals.lab as LocalSecurityLab | undefined;

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve('dist');
    const indexPath = path.join(distDir, 'index.html');
    if (!fs.existsSync(indexPath)) {
      console.error('Production build dist/index.html is missing. Run "npm run build" before starting in production.');
      store?.close();
      process.exit(1);
    }
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(indexPath);
    });
  }

  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(`WhiteHat Agency server listening on http://0.0.0.0:${PORT}`);
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}; shutting down gracefully...`);
    void lab?.stopAll().finally(() => {
      httpServer.close(() => {
        store?.close();
        process.exit(0);
      });
    });
    setTimeout(() => {
      store?.close();
      process.exit(1);
    }, 5000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer();
