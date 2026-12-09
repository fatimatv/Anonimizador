import * as argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/main.js';
import { AuditService } from '../src/modules/audit/audit.service.js';
import { InMemoryJobRepository } from '../src/modules/documents/job.repository.js';
import { StorageService } from '../src/modules/storage/storage.service.js';
import { InMemoryUserRepository, type UserRecord } from '../src/modules/users/user.repository.js';
import { SessionService } from '../src/security/session.js';

const tempRoots: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempRoots.splice(0).map((tempRoot) => fs.rm(tempRoot, { force: true, recursive: true })),
  );
});

async function createEphemeralApp() {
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
  const auditService = new AuditService('ephemeral-test-audit-secret');
  const jobRepository = new InMemoryJobRepository();
  const tempRoot = path.join(os.tmpdir(), 'anonimizador-ephemeral-tests', randomUUID());
  const app = await buildApp({
    auditService,
    jobRepository,
    processingMode: 'ephemeral',
    sessionService: new SessionService({
      cookieName: 'ephemeral_test_session',
      secret: 'ephemeral-test-session-secret',
      ttlSeconds: 300,
    }),
    storageService: new StorageService(tempRoot, 'ephemeral-test-storage-secret'),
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

function multipart(files: { content: string; filename: string }[]) {
  const boundary = `----ephemeral-${randomUUID()}`;
  const parts = files.map(
    (file) =>
      `--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="${file.filename}"\r\nContent-Type: text/plain\r\n\r\n${file.content}\r\n`,
  );

  parts.push(`--${boundary}--\r\n`);

  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    payload: Buffer.from(parts.join('')),
  };
}

describe('ephemeral processing mode', () => {
  it('returns the anonymized result without writing anything anywhere', async () => {
    const context = await createEphemeralApp();
    const { contentType, payload } = multipart([
      {
        content: 'Denunciante: Maria Elena Torres Vega DNI 45678912. Correo canary@example.com.',
        filename: 'a.txt',
      },
      { content: 'Telefono 987654321 de contacto.', filename: 'b.txt' },
    ]);
    const response = await context.app.inject({
      headers: { 'content-type': contentType, cookie: context.cookie },
      method: 'POST',
      payload,
      url: '/uploads/batch',
    });
    const body = response.json<{
      documents: {
        anonymizedPreview: string;
        detections: { endOffset: number; startOffset: number }[];
        id: string;
        status: string;
      }[];
      job: { ephemeral: boolean; id: string; status: string; totalFiles: number };
    }>();

    expect(response.statusCode).toBe(201);
    expect(body.job).toMatchObject({ ephemeral: true, status: 'needs_review', totalFiles: 2 });
    expect(body.documents).toHaveLength(2);
    expect(body.documents[0]?.anonymizedPreview).not.toContain('canary@example.com');
    expect(body.documents[0]?.anonymizedPreview).not.toContain('45678912');
    expect(body.documents[0]?.detections.length).toBeGreaterThan(0);
    expect(body.documents[1]?.anonymizedPreview).not.toContain('987654321');

    // Nothing on disk, nothing in the repository, no content in the audit trail.
    await expect(fs.readdir(context.tempRoot)).rejects.toThrow();
    expect(context.jobRepository.snapshot()).toBe(
      JSON.stringify({ detectedEntities: [], documents: [], jobs: [] }),
    );
    expect(JSON.stringify(context.auditService.list(100))).not.toContain('canary');
    expect(JSON.stringify(context.auditService.list(100))).toContain('"mode":"ephemeral"');

    // The ephemeral job does not exist server-side, so it cannot be fetched or leak later.
    const lookup = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'GET',
      url: `/jobs/${body.job.id}`,
    });

    expect(lookup.statusCode).toBe(404);
  });

  it('advertises the mode to the client', async () => {
    const context = await createEphemeralApp();
    const response = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'GET',
      url: '/uploads/limits',
    });

    expect(response.json()).toMatchObject({ processingMode: 'ephemeral' });
  });

  it('honors the selected categories like the persistent mode', async () => {
    const context = await createEphemeralApp();
    const boundary = `----ephemeral-${randomUUID()}`;
    const payload = Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="config"\r\n\r\n{"categories":["contact"]}\r\n` +
        `--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nDNI 45678912 correo canary@example.com\r\n--${boundary}--\r\n`,
    );
    const response = await context.app.inject({
      headers: {
        'content-type': `multipart/form-data; boundary=${boundary}`,
        cookie: context.cookie,
      },
      method: 'POST',
      payload,
      url: '/uploads/batch',
    });
    const preview = response.json<{ documents: { anonymizedPreview: string }[] }>().documents[0]
      ?.anonymizedPreview;

    expect(preview).toContain('45678912');
    expect(preview).not.toContain('canary@example.com');
  });
});
