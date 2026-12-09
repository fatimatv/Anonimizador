import {
  ANONYMIZATION_PROFILES,
  type AnonymizationConfig,
  disabledEntityTypes,
  ENTITY_GROUPS,
  REPLACEMENT_TYPES,
  resolveAnonymizationConfig,
  type MaskingPolicy,
} from '@document-anonymizer/rules-engine';
import { randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { firstHeaderValue } from '../../common/utils/headers.js';
import { canAccessRole, type AuthenticatedUser } from '../../common/guards/roles.js';
import type {
  DetectedEntityRecord,
  DocumentRecord,
  JobRecord,
  JobRepository,
} from '../documents/job.repository.js';
import type { AuditService } from '../audit/audit.service.js';
import type { ProcessingQueue } from '../processing/processing.queue.js';
import type { StorageService } from '../storage/storage.service.js';
import {
  FileValidationService,
  type IncomingUploadFile,
  type UploadValidationError,
  type ValidatedUploadFile,
} from './file-validation.service.js';
import type {
  EphemeralProcessingService,
  ProcessingMode,
} from '../processing/ephemeral.service.js';
import type { UploadLimits } from './upload.config.js';

interface UploadRoutesOptions {
  auditService: AuditService;
  ephemeralProcessingService: EphemeralProcessingService;
  fileValidationService: FileValidationService;
  getCurrentUser: (request: FastifyRequest) => Promise<AuthenticatedUser | null>;
  jobRepository: JobRepository;
  processingMode: ProcessingMode;
  processingQueue: ProcessingQueue;
  storageService: StorageService;
  ttlMinutes: number;
  uploadLimits: UploadLimits;
}

export async function registerUploadRoutes(
  app: FastifyInstance,
  options: UploadRoutesOptions,
): Promise<void> {
  app.get('/uploads/limits', async (request, reply) => {
    const currentUser = await options.getCurrentUser(request);

    if (!currentUser) {
      return reply.code(401).send({ error: 'authentication_required' });
    }

    return {
      maxBatchFiles: options.uploadLimits.maxBatchFiles,
      maxFileSizeBytes: options.uploadLimits.maxFileSizeBytes,
      maxFileSizeMb: options.uploadLimits.maxFileSizeMb,
      supportedExtensions: ['.txt', '.pdf', '.docx'],
      supportedMimeTypes: [
        'text/plain',
        'application/pdf',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      ],
      processingMode: options.processingMode,
      anonymization: {
        defaultMaskingPolicy: resolveDefaultMaskingPolicy(),
        groups: ENTITY_GROUPS,
        profiles: ANONYMIZATION_PROFILES,
        replacementTypes: REPLACEMENT_TYPES,
      },
    };
  });

  app.post('/uploads/batch', async (request, reply) => {
    const currentUser = await options.getCurrentUser(request);

    if (!currentUser) {
      return reply.code(401).send({ error: 'authentication_required' });
    }

    if (!canAccessRole(currentUser, ['admin', 'operator'])) {
      options.auditService.record({
        actorUserId: currentUser.id,
        action: 'security_event',
        resourceType: 'upload',
        result: 'blocked',
        metadata: {
          actorRole: currentUser.role,
          reason: 'insufficient_role',
          requiredRole: 'admin_or_operator',
        },
        ipHash: options.auditService.hashValue(request.ip),
        userAgentHash: options.auditService.hashValue(
          firstHeaderValue(request.headers['user-agent']),
        ),
      });

      return reply.code(403).send({ error: 'insufficient_role' });
    }

    const collected = await collectUploadFiles(request, options);

    if ('code' in collected) {
      recordUploadRejected(request, options, currentUser, collected);

      return reply.code(400).send({ error: collected.code });
    }

    const incomingFiles = collected.files;
    const configResult = resolveAnonymizationConfig(
      parseConfigField(collected.configField),
      resolveDefaultMaskingPolicy(),
    );

    if (!configResult.ok) {
      recordUploadRejected(request, options, currentUser, { code: 'invalid_anonymization_config' });

      return reply.code(400).send({ error: configResult.error });
    }

    const anonymizationConfig = configResult.config;
    const validatedFiles = options.fileValidationService.validateBatch(incomingFiles);

    if (!Array.isArray(validatedFiles)) {
      recordUploadRejected(request, options, currentUser, validatedFiles);

      return reply.code(400).send({ error: validatedFiles.code });
    }

    if (options.processingMode === 'ephemeral') {
      return await replyEphemeralBatch({
        anonymizationConfig,
        currentUser,
        files: validatedFiles,
        options,
        reply,
        request,
      });
    }

    const expiresAt = new Date(Date.now() + options.ttlMinutes * 60 * 1000);
    const job = await options.jobRepository.createJob({
      anonymizationConfig,
      createdByUserId: currentUser.id,
      expiresAt,
      totalFiles: validatedFiles.length,
    });
    const documents = [];

    for (const file of validatedFiles) {
      const storedFile = await options.storageService.saveOriginal({
        buffer: file.buffer,
        extension: file.extension,
        jobId: job.id,
        userId: currentUser.id,
      });
      const document = await options.jobRepository.createDocument({
        contentHash: file.contentHash,
        expiresAt,
        fileSizeBytes: file.fileSizeBytes,
        jobId: job.id,
        originalFileNameHash: file.originalFileNameHash,
        originalMimeType: file.mimeType,
        originalStorageKey: storedFile.storageKey,
        validationSummary: {
          extension: file.extension,
        },
      });

      documents.push(document);
    }

    options.auditService.record({
      actorUserId: currentUser.id,
      action: 'upload_completed',
      resourceId: job.id,
      resourceType: 'job',
      result: 'success',
      metadata: {
        disabledEntityTypes: disabledEntityTypes(anonymizationConfig),
        documentCount: documents.length,
        maskingPolicy: anonymizationConfig.maskingPolicy,
        totalBytes: validatedFiles.reduce((sum, file) => sum + file.fileSizeBytes, 0),
      },
      ipHash: options.auditService.hashValue(request.ip),
      userAgentHash: options.auditService.hashValue(
        firstHeaderValue(request.headers['user-agent']),
      ),
    });

    await options.jobRepository.updateJobStatus(job.id, 'queued');

    for (const document of documents) {
      await options.processingQueue.enqueueDocument(document.id);
    }

    const updatedJob = await options.jobRepository.getJobById(job.id);
    const updatedDocuments = await options.jobRepository.getDocumentsByJobId(job.id);
    const serializedDocuments = [];

    for (const document of updatedDocuments) {
      serializedDocuments.push(await serializeUploadDocument(document, options));
    }

    return reply.code(201).send({
      documents: serializedDocuments,
      job: serializeJob(updatedJob ?? job),
    });
  });
}

/**
 * Ephemeral mode: everything happens in memory and the response is the only copy of the
 * result. No file is written, no job/document/detection row is created.
 */
async function replyEphemeralBatch(input: {
  anonymizationConfig: AnonymizationConfig;
  currentUser: AuthenticatedUser;
  files: ValidatedUploadFile[];
  options: UploadRoutesOptions;
  reply: FastifyReply;
  request: FastifyRequest;
}) {
  const { anonymizationConfig, currentUser, files, options, reply, request } = input;
  const ephemeralJobId = randomUUID();
  const documents = [];
  let processedFiles = 0;
  let failedFiles = 0;
  let riskLevel: JobRecord['riskLevel'] = 'low';
  const riskRank = { critical: 4, high: 3, low: 1, medium: 2 } as const;

  options.auditService.record({
    actorUserId: currentUser.id,
    action: 'upload_completed',
    resourceId: ephemeralJobId,
    resourceType: 'job',
    result: 'success',
    metadata: {
      disabledEntityTypes: disabledEntityTypes(anonymizationConfig),
      documentCount: files.length,
      maskingPolicy: anonymizationConfig.maskingPolicy,
      mode: 'ephemeral',
      totalBytes: files.reduce((sum, file) => sum + file.fileSizeBytes, 0),
    },
    ipHash: options.auditService.hashValue(request.ip),
    userAgentHash: options.auditService.hashValue(firstHeaderValue(request.headers['user-agent'])),
  });

  // Sequential on purpose: bounds peak memory to one document at a time.
  for (const file of files) {
    const documentId = randomUUID();

    try {
      const analysis = await options.ephemeralProcessingService.analyze({
        buffer: file.buffer,
        config: anonymizationConfig,
        mimeType: file.mimeType,
        pseudonymScheme: files.length > 1 ? 'stable' : 'sequential',
      });

      processedFiles += 1;

      if (riskRank[analysis.detectionSummary.riskLevel] > riskRank[riskLevel]) {
        riskLevel = analysis.detectionSummary.riskLevel;
      }

      options.auditService.record({
        actorUserId: currentUser.id,
        action: 'detection_completed',
        resourceId: documentId,
        resourceType: 'document',
        result: 'success',
        metadata: {
          disabledEntityTypes: analysis.detectionSummary.disabledEntityTypes ?? [],
          entityCounts: Object.fromEntries(
            Object.entries(analysis.detectionSummary.entityCounts).filter(
              (entry): entry is [string, number] => typeof entry[1] === 'number',
            ),
          ),
          mode: 'ephemeral',
          riskLevel: analysis.detectionSummary.riskLevel,
          rulesVersion: analysis.detectionSummary.rulesVersion,
          totalEntities: analysis.detectionSummary.totalEntities,
        },
      });
      documents.push({
        anonymizedPreview: analysis.anonymizedText,
        detectionSummary: analysis.detectionSummary,
        detections: analysis.detections.map((detection) => ({
          category: detection.category,
          confidence: detection.confidence,
          endOffset: detection.endOffset,
          entityType: detection.entityType,
          id: randomUUID(),
          previewMasked: detection.previewMasked,
          replacementType: detection.replacementType,
          ruleId: detection.ruleId ?? null,
          startOffset: detection.startOffset,
        })),
        fileSizeBytes: file.fileSizeBytes,
        id: documentId,
        mimeType: file.mimeType,
        status: 'needs_review',
        validationSummary: {
          anonymization: { replacementsApplied: analysis.replacementsApplied },
          extension: file.extension,
        },
      });
    } catch (error) {
      failedFiles += 1;
      options.auditService.record({
        actorUserId: currentUser.id,
        action: 'security_event',
        resourceId: documentId,
        resourceType: 'document',
        result: 'failure',
        metadata: {
          errorName: error instanceof Error ? error.name : 'UnknownError',
          mode: 'ephemeral',
          reason: 'local_processing_failed',
        },
      });
      documents.push({
        anonymizedPreview: null,
        detectionSummary: null,
        detections: [],
        fileSizeBytes: file.fileSizeBytes,
        id: documentId,
        mimeType: file.mimeType,
        status: 'failed',
        validationSummary: { extension: file.extension },
      });
    }
  }

  return reply.code(201).send({
    documents,
    job: {
      ephemeral: true,
      expiresAt: null,
      failedFiles,
      id: ephemeralJobId,
      processedFiles,
      riskLevel,
      status: processedFiles > 0 ? 'needs_review' : 'failed',
      totalFiles: files.length,
    },
  });
}

function serializeJob(job: JobRecord) {
  return {
    expiresAt: job.expiresAt,
    failedFiles: job.failedFiles,
    id: job.id,
    processedFiles: job.processedFiles,
    riskLevel: job.riskLevel,
    status: job.status,
    totalFiles: job.totalFiles,
  };
}

async function serializeUploadDocument(document: DocumentRecord, options: UploadRoutesOptions) {
  const detections = await options.jobRepository.getDetectedEntitiesByDocumentId(document.id);
  const anonymizedPreview =
    document.anonymizedStorageKey &&
    (document.validationSummary.anonymization?.replacementsApplied ?? 0) > 0
      ? (await options.storageService.read(document.anonymizedStorageKey)).toString('utf8')
      : null;

  return {
    anonymizedPreview,
    detectionSummary: document.detectionSummary,
    detections: detections.map(serializeDetection),
    fileSizeBytes: document.fileSizeBytes,
    id: document.id,
    mimeType: document.originalMimeType,
    status: document.status,
    validationSummary: document.validationSummary,
  };
}

function serializeDetection(detection: DetectedEntityRecord) {
  return {
    category: detection.category,
    confidence: detection.confidence,
    endOffset: detection.endOffset,
    entityType: detection.entityType,
    id: detection.id,
    previewMasked: detection.previewMasked,
    replacementType: detection.replacementType,
    ruleId: detection.ruleId,
    startOffset: detection.startOffset,
  };
}

async function collectUploadFiles(
  request: FastifyRequest,
  options: UploadRoutesOptions,
): Promise<{ configField: string | null; files: IncomingUploadFile[] } | UploadValidationError> {
  if (!request.isMultipart()) {
    return { code: 'empty_batch' };
  }

  const files: IncomingUploadFile[] = [];
  let configField: string | null = null;

  try {
    for await (const part of request.parts()) {
      if (part.type === 'field') {
        if (part.fieldname === 'config' && typeof part.value === 'string') {
          configField = part.value;
        }

        continue;
      }

      if (files.length >= options.uploadLimits.maxBatchFiles + 1) {
        return { code: 'too_many_files' };
      }

      const buffer = await part.toBuffer();
      files.push({
        buffer,
        filename: part.filename,
        mimeType: part.mimetype,
      });
    }
  } catch {
    return { code: 'file_too_large' };
  }

  return { configField, files };
}

const MAX_CONFIG_FIELD_LENGTH = 8_192;

function parseConfigField(value: string | null): unknown {
  if (value === null || value.trim() === '') {
    return undefined;
  }

  if (value.length > MAX_CONFIG_FIELD_LENGTH) {
    return 'invalid';
  }

  try {
    return JSON.parse(value) as unknown;
  } catch {
    return 'invalid';
  }
}

function resolveDefaultMaskingPolicy(): MaskingPolicy {
  return process.env.ANONYMIZATION_MASKING_POLICY === 'strict' ? 'strict' : 'balanced';
}

function recordUploadRejected(
  request: FastifyRequest,
  options: UploadRoutesOptions,
  currentUser: AuthenticatedUser,
  validationError: UploadValidationError,
): void {
  options.auditService.record({
    actorUserId: currentUser.id,
    action: 'upload_rejected',
    resourceType: 'upload',
    result: 'blocked',
    metadata: {
      fileNameHash: validationError.fileNameHash ?? null,
      reason: validationError.code,
    },
    ipHash: options.auditService.hashValue(request.ip),
    userAgentHash: options.auditService.hashValue(firstHeaderValue(request.headers['user-agent'])),
  });
}
