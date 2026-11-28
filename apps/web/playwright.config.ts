import { defineConfig } from '@playwright/test';

const apiPort = Number(process.env.PLAYWRIGHT_API_PORT || 4000);
const webPort = Number(process.env.PLAYWRIGHT_WEB_PORT || 3000);
const baseURL = process.env.PLAYWRIGHT_BASE_URL || `http://127.0.0.1:${webPort}`;

export default defineConfig({
  testDir: './e2e',
  timeout: 45_000,
  retries: process.env.CI ? 1 : 0,
  use: {
    baseURL,
    headless: true,
    trace: 'retain-on-failure',
  },
  webServer: [
    {
      command: 'npm run start --workspace=@chainrelease/api',
      cwd: '../..',
      url: `http://127.0.0.1:${apiPort}/api/v1/health`,
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
      env: {
        NODE_ENV: 'test',
        API_PORT: String(apiPort),
        DATABASE_URL: 'memory://',
        USE_EXTERNAL_WORKER: 'false',
        CORS_ORIGIN: baseURL,
      },
    },
    {
      command: 'npm run dev --workspace=@chainrelease/web',
      cwd: '../..',
      url: baseURL,
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
      env: {
        PORT: String(webPort),
        NEXT_PUBLIC_API_URL: `http://127.0.0.1:${apiPort}/api/v1`,
      },
    },
  ],
});
