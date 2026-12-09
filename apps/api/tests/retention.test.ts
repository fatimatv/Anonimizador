import * as argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/main.js';
import { AuditService } from '../src/modules/audit/audit.service.js';
import { DeletionService } from '../src/modules/deletion/deletion.service.js';
import { InMemoryJobRepository } from '../src/modules/documents/job.repository.js';
import { StorageService } from '../src/modules/storage/storage.service.js';
import { InMemoryUserRepository, type UserRecord } from '../src/modules/users/user.repository.js';
import { SessionService } from '../src/security/session.js';

const CANARY_EMAIL = 'canary7f3a9c@example.com';
const CANARY_TEXT = 'CANARYTOKENzq81x';

const tempRoots: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempRoots.splice(0).map((tempRoot) => fs.rm(tempRoot, { force: true, recursive: true })),
  );
});

async function createRetentionTestApp(storageFactory?: (root: string) => StorageService) {
  const now = new Date();
  const user: UserRecord = {
    createdAt: now,
    email: 'operator@example.local',
    failedLoginAttempts: 0,
    id: 'operator-user',
    isActive: true,
    lockedUntil: null,
    passwordHash: await argon2.hash('correct-password'),
    role: 'operator',
    updatedAt: now,
  };
  const auditService = new AuditService('retention-test-audit-secret');
  const jobRepository = new InMemoryJobRepository();
  const tempRoot = path.join(os.tmpdir(), 'anonimizador-retention-tests', randomUUID());
  const storageService =
    storageFactory?.(tempRoot) ?? new StorageService(tempRoot, 'retention-test-storage-secret');
  const app = await buildApp({
    auditService,
    jobRepository,
    sessionService: new SessionService({
      cookieName: 'retention_test_session',
      secret: 'retention-test-session-secret',
      ttlSeconds: 300,
    }),
    storageService,
    userRepository: new InMemoryUserRepository({ users: [user] }),
  });

  tempRoots.push(tempRoot);

  const loginResponse = await app.inject({
    method: 'POST',
    payload: { email: user.email, password: 'correct-password' },
    url: '/auth/login',
  });
  const cookieHeader = String(loginResponse.headers['set-cookie']).split(';')[0] ?? '';

  return { app, auditService, cookieHeader, jobRepository, storageService, tempRoot };
}

function multipartText(filename: string, content: string) {
  const boundary = `----retention-${randomUUID()}`;
  const payload = Buffer.from(
    [
      `--${boundary}`,
      `Content-Disposition: form-data; name="files"; filename="${filename}"`,
      'Content-Type: text/plain',
      '',
      content,
      `--${boundary}--`,
      '',
    ].join('\r\n'),
  );

  return { contentType: `multipart/form-data; boundary=${boundary}`, payload };
}

async function readAllFiles(root: string): Promise<{ content: string; file: string }[]> {
  const found: { content: string; file: string }[] = [];

  async function walk(directory: string): Promise<void> {
    let entries;

    try {
      entries = await fs.readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(directory, entry.name);

      if (entry.isDirectory()) {
        await walk(fullPath);
      } else {
        found.push({ content: await fs.readFile(fullPath, 'utf8'), file: fullPath });
      }
    }
  }

  await walk(root);

  return found;
}

async function uploadCanary(context: Awaited<ReturnType<typeof createRetentionTestApp>>) {
  const { contentType, payload } = multipartText(
    'canary.txt',
    `Contacto: ${CANARY_EMAIL}. Nota interna ${CANARY_TEXT}.`,
  );
  const response = await context.app.inject({
    headers: { 'content-type': contentType, cookie: context.cookieHeader },
    method: 'POST',
    payload,
    url: '/uploads/batch',
  });

  expect(response.statusCode).toBe(201);

  return response.json<{ documents: { id: string }[]; job: { id: string } }>();
}

describe('data retention guarantees', () => {
  it('never persists document content outside file storage, and nothing survives deletion', async () => {
    const context = await createRetentionTestApp();
    const upload = await uploadCanary(context);

    // While the job is alive, neither the repository nor the audit trail may hold content.
    expect(context.jobRepository.snapshot()).not.toContain('canary7f3a9c');
    expect(context.jobRepository.snapshot()).not.toContain(CANARY_TEXT);
    expect(JSON.stringify(context.auditService.list(1000))).not.toContain('canary7f3a9c');

    // Non-PDF originals are dropped as soon as the anonymized text exists.
    const duringLife = await readAllFiles(context.tempRoot);
    expect(duringLife.some((entry) => entry.file.includes(`${path.sep}original${path.sep}`))).toBe(
      false,
    );
    expect(duringLife.some((entry) => entry.content.includes(CANARY_EMAIL))).toBe(false);

    const deleteResponse = await context.app.inject({
      headers: { cookie: context.cookieHeader },
      method: 'DELETE',
      url: `/jobs/${upload.job.id}`,
    });

    expect(deleteResponse.statusCode).toBe(200);

    const remainingFiles = await readAllFiles(context.tempRoot);
    const snapshot = context.jobRepository.snapshot();

    expect(remainingFiles).toEqual([]);
    expect(snapshot).not.toContain('canary7f3a9c');
    expect(snapshot).not.toContain(CANARY_TEXT);
    expect(snapshot).not.toContain('/anonymized/');
    expect(snapshot).not.toContain('rawValueHash');
    expect(JSON.stringify(context.auditService.list(1000))).not.toContain(CANARY_TEXT);

    const proof = await context.app.inject({
      headers: { cookie: context.cookieHeader },
      method: 'GET',
      url: `/jobs/${upload.job.id}/deletion-proof`,
    });

    expect(proof.json()).toMatchObject({
      filesRemaining: 0,
      keysRemaining: 0,
      purged: true,
      status: 'deleted',
    });
  });

  it('keeps the job and reports failure when a file cannot be removed', async () => {
    class StubbornStorage extends StorageService {
      override async deleteVerified(): Promise<void> {
        throw new Error('simulated disk failure');
      }
    }

    const context = await createRetentionTestApp(
      (root) => new StubbornStorage(root, 'retention-test-storage-secret'),
    );
    const upload = await uploadCanary(context);
    const response = await context.app.inject({
      headers: { cookie: context.cookieHeader },
      method: 'DELETE',
      url: `/jobs/${upload.job.id}`,
    });

    expect(response.statusCode).toBe(500);
    expect((await context.jobRepository.getJobById(upload.job.id))?.status).not.toBe('deleted');
    expect(
      context.auditService
        .list(1000)
        .some((event) => event.action === 'deletion_completed' && event.result === 'failure'),
    ).toBe(true);
  });

  it('sweeps files that no record references once past the grace period', async () => {
    const context = await createRetentionTestApp();
    const upload = await uploadCanary(context);
    const orphan = await context.storageService.saveOriginal({
      buffer: Buffer.from(`orphan ${CANARY_TEXT}`),
      extension: '.txt',
      jobId: randomUUID(),
      userId: 'crashed-upload',
    });
    const deletionService = new DeletionService({
      auditService: context.auditService,
      jobRepository: context.jobRepository,
      storageService: context.storageService,
    });

    // A fresh unreferenced file is inside the grace window: a concurrent upload may own it.
    expect(await deletionService.sweepOrphanFiles()).toBe(0);

    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    await fs.utimes(orphan.absolutePath, old, old);

    expect(await deletionService.sweepOrphanFiles()).toBe(1);
    expect(await context.storageService.exists(orphan.storageKey)).toBe(false);

    // Files that a record still references are never touched.
    const documents = await context.jobRepository.getDocumentsByJobId(upload.job.id);
    expect(await context.storageService.exists(documents[0]?.anonymizedStorageKey)).toBe(true);
  });

  it('deletes expired jobs and orphans in one retention cycle', async () => {
    const context = await createRetentionTestApp();
    const upload = await uploadCanary(context);
    const deletionService = new DeletionService({
      auditService: context.auditService,
      jobRepository: context.jobRepository,
      storageService: context.storageService,
    });
    const result = await deletionService.runRetentionCycle(new Date(Date.now() + 24 * 3600 * 1000));

    expect(result.deletedJobs).toBe(1);
    expect(result.failedJobs).toBe(0);
    expect((await context.jobRepository.getJobById(upload.job.id))?.status).toBe('deleted');
    expect(await readAllFiles(context.tempRoot)).toEqual([]);
  });
});
