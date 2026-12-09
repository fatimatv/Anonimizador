import {
  anonymizeText,
  type AnonymizationConfig,
  type AnonymizationOptions,
  type AnonymizationResult,
  type DetectionResult,
} from '@document-anonymizer/rules-engine';

export class AnonymizationService {
  constructor(private readonly options: AnonymizationOptions = resolveAnonymizationOptions()) {}

  anonymize(input: {
    config?: AnonymizationConfig | null;
    pseudonymScheme?: 'sequential' | 'stable';
    detections: readonly DetectionResult[];
    text: string;
  }): AnonymizationResult {
    const { config, pseudonymScheme, ...rest } = input;

    return anonymizeText({
      ...rest,
      options: {
        ...this.options,
        ...(config ? { maskingPolicy: config.maskingPolicy } : {}),
        ...(pseudonymScheme ? { pseudonymScheme } : {}),
      },
    });
  }
}

function resolveAnonymizationOptions(): AnonymizationOptions {
  const maskingPolicy = process.env.ANONYMIZATION_MASKING_POLICY;

  return {
    maskingPolicy: maskingPolicy === 'strict' ? 'strict' : 'balanced',
  };
}
