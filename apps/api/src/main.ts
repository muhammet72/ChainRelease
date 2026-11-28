import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { getEnv } from '@chainrelease/config';
import { json, urlencoded } from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import { AppModule } from './app.module';
import { ApiExceptionFilter } from './common/envelope';

async function bootstrap(): Promise<void> {
  const env = getEnv();
  const app = await NestFactory.create(AppModule, {
    logger: ['error', 'warn', 'log'],
    bodyParser: false,
  });

  app.use(json({ limit: '16mb' }));
  app.use(urlencoded({ extended: true, limit: '16mb' }));

  app.setGlobalPrefix('api/v1');
  app.use(helmet());
  app.enableCors({
    origin: env.CORS_ORIGIN.split(',').map((s) => s.trim()),
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key'],
  });

  app.use(
    rateLimit({
      windowMs: 60 * 1000,
      max: env.NODE_ENV === 'production' ? 200 : 2000,
      standardHeaders: true,
      legacyHeaders: false,
    }),
  );

  app.useGlobalFilters(new ApiExceptionFilter());
  app.enableShutdownHooks();

  await app.listen(env.API_PORT, env.API_HOST);
  console.log(
    `[chainrelease-api] Listening on http://${env.API_HOST}:${env.API_PORT}/api/v1 (${env.NODE_ENV})`,
  );
}

bootstrap().catch((err) => {
  console.error('[chainrelease-api] Fatal bootstrap error:', err);
  process.exit(1);
});
