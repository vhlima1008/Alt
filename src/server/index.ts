import 'reflect-metadata';
import { createHash, timingSafeEqual } from 'node:crypto';
import {
  BadGatewayException,
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  Module,
  Post,
} from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { Request, Response, NextFunction } from 'express';
import { enabled } from '../config';
import { lookup, catalog, InputError, type Query } from '../core';

@Controller('v1')
class AltController {
  @Get('sources') list() {
    return catalog();
  }
  @Post('lookup')
  @HttpCode(200)
  async search(@Body() body: Query) {
    try {
      const result = await lookup(body);
      if (result.results.every((r) => !r.ok))
        throw new BadGatewayException(result);
      return result;
    } catch (e) {
      if (e instanceof InputError) throw new BadRequestException(e.message);
      throw e;
    }
  }
}
@Module({ controllers: [AltController] })
class AltModule {}
const digest = (s: string) => createHash('sha256').update(s).digest();
export async function start() {
  if (!enabled('SERVER')) {
    console.info('Servidor desativado em ALT_SERVER_ENABLED.');
    return;
  }
  const host = process.env.ALT_HOST || '127.0.0.1';
  const port = Number(process.env.ALT_PORT || 4318);
  const keys = (process.env.ALT_API_TOKENS || '')
    .split(',')
    .map((s) => s.trim());
  if (
    keys.some((k) => k.length < 32 || /\s/.test(k)) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  )
    throw Error();
  const tokens = keys.map(digest);
  const app = await NestFactory.create(AltModule, {
    logger: ['error', 'warn'],
  });
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.set('Cache-Control', 'no-store');
    if (req.path === '/health' && req.method === 'GET')
      return res.json({ status: 'ok' });
    const match = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? '');
    if (!match || !tokens.some((k) => timingSafeEqual(k, digest(match[1]))))
      return res
        .set('WWW-Authenticate', 'Bearer')
        .status(401)
        .json({ error: 'Token inválido ou ausente.' });
    return next();
  });
  app.enableShutdownHooks();
  await app.listen(port, host);
  console.log('Alt HTTP em ' + (await app.getUrl()));
  return app;
}
if (require.main === module)
  void start().catch(() => {
    console.error(
      'Falha ao iniciar o Alt. Confira ALT_HOST, ALT_PORT e ALT_API_TOKENS.',
    );
    process.exitCode = 1;
  });
