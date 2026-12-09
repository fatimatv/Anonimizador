import * as argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach } from 'vitest';
import { buildApp } from '../src/main.js';
import type { ProcessingMode } from '../src/modules/processing/ephemeral.service.js';
import { AuditService } from '../src/modules/audit/audit.service.js';
import { InMemoryJobRepository } from '../src/modules/documents/job.repository.js';
import { StorageService } from '../src/modules/storage/storage.service.js';
import { InMemoryUserRepository, type UserRecord } from '../src/modules/users/user.repository.js';
import { SessionService } from '../src/security/session.js';

const tempRoots: string[] = [];

/** Registers cleanup of every temp storage root created through `createTestApp`. */
export function registerTempCleanup(): void {
  afterEach(async () => {
    await Promise.all(
      tempRoots.splice(0).map((tempRoot) => fs.rm(tempRoot, { force: true, recursive: true })),
    );
  });
}

export async function createTestApp(
  options: { processingMode?: ProcessingMode; role?: UserRecord['role'] } = {},
) {
  const role = options.role ?? 'admin';
  const now = new Date();
  const user: UserRecord = {
    createdAt: now,
    email: `${role}@example.local`,
    failedLoginAttempts: 0,
    id: `${role}-user`,
    isActive: true,
    lockedUntil: null,
    passwordHash: await argon2.hash('correct-password'),
    role,
    updatedAt: now,
  };
  const auditService = new AuditService('support-test-audit-secret');
  const jobRepository = new InMemoryJobRepository();
  const tempRoot = path.join(os.tmpdir(), 'anonimizador-support-tests', randomUUID());
  const app = await buildApp({
    auditService,
    jobRepository,
    ...(options.processingMode ? { processingMode: options.processingMode } : {}),
    sessionService: new SessionService({
      cookieName: 'support_test_session',
      secret: 'support-test-session-secret',
      ttlSeconds: 300,
    }),
    storageService: new StorageService(tempRoot, 'support-test-storage-secret'),
    userRepository: new InMemoryUserRepository({ users: [user] }),
  });

  tempRoots.push(tempRoot);

  const login = await app.inject({
    method: 'POST',
    payload: { email: user.email, password: 'correct-password' },
    url: '/auth/login',
  });

  return {
    app,
    auditService,
    cookie: String(login.headers['set-cookie']).split(';')[0] ?? '',
    jobRepository,
    tempRoot,
  };
}

export function multipartFiles(files: { content: string; filename: string }[], config?: unknown) {
  const boundary = `----support-${randomUUID()}`;
  const parts: string[] = [];

  if (config !== undefined) {
    parts.push(
      `--${boundary}\r\nContent-Disposition: form-data; name="config"\r\n\r\n${JSON.stringify(config)}\r\n`,
    );
  }

  for (const file of files) {
    parts.push(
      `--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="${file.filename}"\r\nContent-Type: text/plain\r\n\r\n${file.content}\r\n`,
    );
  }

  parts.push(`--${boundary}--\r\n`);

  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    payload: Buffer.from(parts.join('')),
  };
}
