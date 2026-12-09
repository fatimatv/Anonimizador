import type { AnonymizationConfig, DetectionResult } from '@document-anonymizer/rules-engine';
import type { AnonymizationService } from '../anonymization/anonymization.service.js';
import type { DetectionService } from '../detection/detection.service.js';
import type { DetectionSummaryRecord } from '../documents/job.repository.js';
import type { TextExtractionService } from './text-extraction.service.js';

export type ProcessingMode = 'ephemeral' | 'persistent';

export interface EphemeralAnalysis {
  anonymizedText: string;
  detectionSummary: DetectionSummaryRecord;
  detections: DetectionResult[];
  extractedTextLength: number;
  replacementsApplied: number;
}

/**
 * Runs the whole pipeline (extract, detect, anonymize) in memory. Nothing is written to disk
 * or to the database: the caller receives the result and the buffers are garbage collected.
 */
export class EphemeralProcessingService {
  constructor(
    private readonly options: {
      anonymizationService: AnonymizationService;
      detectionService: DetectionService;
      textExtractionService: TextExtractionService;
    },
  ) {}

  async analyze(input: {
    buffer: Buffer;
    config: AnonymizationConfig | null;
    mimeType: string;
    pseudonymScheme?: 'sequential' | 'stable';
  }): Promise<EphemeralAnalysis> {
    const extraction = await this.options.textExtractionService.extract({
      buffer: input.buffer,
      mimeType: input.mimeType,
    });
    const detection = this.options.detectionService.detect(extraction.text, input.config);
    const anonymization = this.options.anonymizationService.anonymize({
      config: input.config,
      ...(input.pseudonymScheme ? { pseudonymScheme: input.pseudonymScheme } : {}),
      detections: detection.detections,
      text: extraction.text,
    });

    return {
      anonymizedText: anonymization.anonymizedText,
      detectionSummary: {
        ...detection.summary,
        rulesVersion: detection.rulesVersion,
      },
      detections: detection.detections,
      extractedTextLength: extraction.extractedTextLength,
      replacementsApplied: anonymization.summary.replacementsApplied,
    };
  }
}

export function resolveProcessingMode(): ProcessingMode {
  const configured = process.env.PROCESSING_MODE;

  if (configured === 'ephemeral' || configured === 'persistent') {
    return configured;
  }

  // Serverless instances have no durable, shared disk: never pretend to store files there.
  return process.env.VERCEL === '1' ? 'ephemeral' : 'persistent';
}
