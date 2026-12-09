import type { AuditService } from '../audit/audit.service.js';
import type { JobRepository } from '../documents/job.repository.js';
import type { StorageService } from '../storage/storage.service.js';

export type DeletionReason = 'expired_ttl' | 'manual';

export interface DeleteJobResult {
  deletedDocuments: number;
  /** True only when files are proven gone and database records were scrubbed. */
  verified: boolean;
}

export interface RetentionCycleResult {
  deletedJobs: number;
  failedJobs: number;
  orphanFilesRemoved: number;
}

const MIN_ORPHAN_GRACE_MS = 10 * 60 * 1000;

export class DeletionService {
  constructor(
    private readonly options: {
      auditService: AuditService;
      jobRepository: JobRepository;
      orphanGraceMs?: number;
      storageService: StorageService;
    },
  ) {}

  async deleteJob(input: {
    actorUserId: string | null;
    jobId: string;
    reason: DeletionReason;
  }): Promise<DeleteJobResult> {
    const documents = await this.options.jobRepository.getDocumentsByJobId(input.jobId);

    try {
      for (const document of documents) {
        await this.options.storageService.deleteVerified(document.originalStorageKey);
        await this.options.storageService.deleteVerified(document.anonymizedStorageKey);
      }

      // Remove the whole job folder too, so stray files nobody references cannot survive.
      const anyKey = documents
        .flatMap((document) => [document.originalStorageKey, document.anonymizedStorageKey])
        .find((key): key is string => typeof key === 'string' && key.length > 0);

      await this.options.storageService.deleteJobFolderForKey(anyKey);
    } catch (error) {
      // Never claim a deletion that did not happen: keep the job so the next cycle retries.
      this.options.auditService.record({
        actorUserId: input.actorUserId,
        action: 'deletion_completed',
        resourceId: input.jobId,
        resourceType: 'job',
        result: 'failure',
        metadata: {
          errorName: error instanceof Error ? error.name : 'UnknownError',
          jobId: input.jobId,
          reason: input.reason,
          stage: 'storage',
        },
      });

      return { deletedDocuments: 0, verified: false };
    }

    const scrubbedJob = await this.options.jobRepository.markJobDeleted(input.jobId);
    const verified = scrubbedJob !== null;

    this.options.auditService.record({
      actorUserId: input.actorUserId,
      action: 'deletion_completed',
      resourceId: input.jobId,
      resourceType: 'job',
      result: verified ? 'success' : 'failure',
      metadata: {
        deletedDocuments: documents.length,
        jobId: input.jobId,
        reason: input.reason,
        ...(verified ? {} : { stage: 'records' }),
      },
    });

    return {
      deletedDocuments: documents.length,
      verified,
    };
  }

  async deleteExpiredJobs(now = new Date()): Promise<number> {
    const result = await this.deleteExpiredJobsDetailed(now);

    return result.deleted;
  }

  /** Files on disk that no active database record references. */
  async sweepOrphanFiles(now = Date.now()): Promise<number> {
    const knownKeys = new Set(await this.options.jobRepository.listActiveStorageKeys());

    return await this.options.storageService.sweepOrphans({
      graceMs: Math.max(this.options.orphanGraceMs ?? 0, MIN_ORPHAN_GRACE_MS),
      knownKeys,
      now,
    });
  }

  async runRetentionCycle(now = new Date()): Promise<RetentionCycleResult> {
    const expired = await this.deleteExpiredJobsDetailed(now);
    const orphanFilesRemoved = await this.sweepOrphanFiles(now.getTime());

    return {
      deletedJobs: expired.deleted,
      failedJobs: expired.failed,
      orphanFilesRemoved,
    };
  }

  /**
   * Evidence that nothing of the job remains: no files under its folder and no
   * database references. Safe to expose to the job owner.
   */
  async verifyJobPurged(jobId: string): Promise<{
    filesRemaining: number;
    keysRemaining: number;
    purged: boolean;
  }> {
    const documents = await this.options.jobRepository.getDocumentsByJobId(jobId);
    const keysRemaining = documents.filter(
      (document) => document.originalStorageKey || document.anonymizedStorageKey,
    ).length;
    const filesRemaining = await this.options.storageService.countFilesForJob(jobId);

    return {
      filesRemaining,
      keysRemaining,
      purged: filesRemaining === 0 && keysRemaining === 0,
    };
  }

  private async deleteExpiredJobsDetailed(now: Date): Promise<{ deleted: number; failed: number }> {
    const expiredJobs = await this.options.jobRepository.listExpiredJobs(now);
    let deleted = 0;
    let failed = 0;

    for (const job of expiredJobs) {
      const result = await this.deleteJob({
        actorUserId: null,
        jobId: job.id,
        reason: 'expired_ttl',
      });

      if (result.verified) {
        deleted += 1;
      } else {
        failed += 1;
      }
    }

    return { deleted, failed };
  }
}
