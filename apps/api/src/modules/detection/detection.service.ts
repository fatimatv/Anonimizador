import { randomBytes } from 'node:crypto';
import {
  detectSensitiveEntities,
  type AnonymizationConfig,
  RULES_ENGINE_VERSION,
  type DetectionEngineOptions,
  type DetectionEngineResult,
} from '@document-anonymizer/rules-engine';

export interface DetectionServiceResult extends DetectionEngineResult {
  rulesVersion: string;
}

export class DetectionService {
  detect(text: string, config?: AnonymizationConfig | null): DetectionServiceResult {
    const hashSecret = resolveDetectionHashSecret();
    const detectionOptions: DetectionEngineOptions = {
      ...(hashSecret ? { hashSecret } : {}),
      ...(config
        ? {
            enabledEntityTypes: config.enabledEntityTypes,
            replacementOverrides: config.replacementOverrides,
          }
        : {}),
    };
    const result = detectSensitiveEntities(text, detectionOptions);

    return {
      ...result,
      rulesVersion: RULES_ENGINE_VERSION,
    };
  }
}

function resolveDetectionHashSecret(): string | undefined {
  const configuredSecret = process.env.DETECTION_HASH_SECRET ?? process.env.AUDIT_HASH_SECRET;

  if (configuredSecret) {
    return configuredSecret;
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error('DETECTION_HASH_SECRET or AUDIT_HASH_SECRET is required in production');
  }

  // Never fall back to an unkeyed hash: low-entropy values (DNI, phone) would be trivially
  // reversible. Without configuration use a random secret that only lives in this process.
  return process.env.SESSION_SECRET ?? processFallbackSecret;
}

const processFallbackSecret = randomBytes(32).toString('hex');
