import { pathToFileURL } from 'node:url';
import type { RetentionCycleResult } from './modules/deletion/deletion.service.js';
import { closeRuntimeServices, createRuntimeServices } from './runtime/services.js';

export async function runRetentionCleanup(): Promise<RetentionCycleResult> {
  const { deletionService } = await createRuntimeServices({});

  try {
    return await deletionService.runRetentionCycle();
  } finally {
    await closeRuntimeServices();
  }
}

const isMainModule = process.argv[1]
  ? import.meta.url === pathToFileURL(process.argv[1]).href
  : false;

if (isMainModule) {
  runRetentionCleanup()
    .then((result) => {
      console.warn('retention_cleanup_completed', result);
    })
    .catch((error: unknown) => {
      const errorName = error instanceof Error ? error.name : 'UnknownError';

      console.error('retention_cleanup_failed', { errorName });
      process.exit(1);
    });
}
