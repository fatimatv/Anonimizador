import { timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  closeRuntimeServices,
  createRuntimeServices,
} from '../../apps/api/src/runtime/services.js';

process.env.TEMP_STORAGE_ROOT ??= '/tmp/anonimizador';

/**
 * Scheduled retention cycle (see `crons` in vercel.json). Vercel sends
 * `Authorization: Bearer $CRON_SECRET`; without a configured secret the endpoint refuses to run.
 */
export default async function handler(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const secret = process.env.CRON_SECRET;

  if (!secret) {
    respond(response, 503, { error: 'cron_not_configured' });
    return;
  }

  if (!isAuthorized(request.headers.authorization, secret)) {
    respond(response, 401, { error: 'unauthorized' });
    return;
  }

  try {
    const { deletionService } = await createRuntimeServices({});
    const result = await deletionService.runRetentionCycle();

    respond(response, 200, result);
  } catch (error) {
    console.error('retention_cron_failed', {
      errorName: error instanceof Error ? error.name : 'UnknownError',
    });
    respond(response, 500, { error: 'retention_cycle_failed' });
  } finally {
    await closeRuntimeServices();
  }
}

function isAuthorized(header: string | undefined, secret: string): boolean {
  const expected = Buffer.from(`Bearer ${secret}`);
  const received = Buffer.from(header ?? '');

  return received.length === expected.length && timingSafeEqual(received, expected);
}

function respond(response: ServerResponse, status: number, body: unknown): void {
  response.statusCode = status;
  response.setHeader('content-type', 'application/json');
  response.end(JSON.stringify(body));
}
