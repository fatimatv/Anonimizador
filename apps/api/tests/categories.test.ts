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

async function createApp() {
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
  const auditService = new AuditService('categories-test-audit-secret');
  const jobRepository = new InMemoryJobRepository();
  const tempRoot = path.join(os.tmpdir(), 'anonimizador-categories-tests', randomUUID());
  const app = await buildApp({
    auditService,
    jobRepository,
    sessionService: new SessionService({
      cookieName: 'categories_test_session',
      secret: 'categories-test-session-secret',
      ttlSeconds: 300,
    }),
    storageService: new StorageService(tempRoot, 'categories-test-storage-secret'),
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
  };
}

function multipart(files: { content: string; filename: string }[], config?: unknown) {
  const boundary = `----categories-${randomUUID()}`;
  const parts: string[] = [];

  // The config field deliberately comes AFTER the files: order must not matter.
  for (const file of files) {
    parts.push(
      `--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="${file.filename}"\r\nContent-Type: text/plain\r\n\r\n${file.content}\r\n`,
    );
  }

  if (config !== undefined) {
    const serialized = typeof config === 'string' ? config : JSON.stringify(config);

    parts.push(
      `--${boundary}\r\nContent-Disposition: form-data; name="config"\r\n\r\n${serialized}\r\n`,
    );
  }

  parts.push(`--${boundary}--\r\n`);

  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    payload: Buffer.from(parts.join('')),
  };
}

const SAMPLE =
  'Denunciante: Maria Elena Torres Vega DNI 12345678. Correo persona@example.com. Telefono 987654321.';

async function upload(context: Awaited<ReturnType<typeof createApp>>, config?: unknown) {
  const { contentType, payload } = multipart([{ content: SAMPLE, filename: 'a.txt' }], config);

  return await context.app.inject({
    headers: { 'content-type': contentType, cookie: context.cookie },
    method: 'POST',
    payload,
    url: '/uploads/batch',
  });
}

describe('selectable anonymization categories', () => {
  it('exposes the category catalogue to the UI', async () => {
    const context = await createApp();
    const response = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'GET',
      url: '/uploads/limits',
    });
    const body = response.json<{
      anonymization: { groups: { id: string }[]; profiles: { id: string }[] };
    }>();

    expect(body.anonymization.groups.map((group) => group.id)).toContain('contact');
    expect(body.anonymization.profiles.map((profile) => profile.id)).toContain('maximum');
  });

  it('anonymizes everything when no config is sent (backwards compatible)', async () => {
    const context = await createApp();
    const response = await upload(context);
    const body = response.json<{ documents: { anonymizedPreview: string }[] }>();

    expect(response.statusCode).toBe(201);
    expect(body.documents[0]?.anonymizedPreview).not.toContain('12345678');
    expect(body.documents[0]?.anonymizedPreview).not.toContain('persona@example.com');
    expect(body.documents[0]?.anonymizedPreview).not.toContain('Torres');
  });

  it('leaves untouched the categories the user turned off, and says so', async () => {
    const context = await createApp();
    const response = await upload(context, { categories: ['contact'] });
    const body = response.json<{
      documents: {
        anonymizedPreview: string;
        detectionSummary: { disabledEntityTypes: string[]; entityCounts: Record<string, number> };
      }[];
      job: { id: string };
    }>();
    const document = body.documents[0];

    expect(response.statusCode).toBe(201);
    expect(document?.anonymizedPreview).not.toContain('persona@example.com');
    expect(document?.anonymizedPreview).not.toContain('987654321');
    expect(document?.anonymizedPreview).toContain('12345678');
    expect(document?.anonymizedPreview).toContain('Torres');
    expect(document?.detectionSummary.disabledEntityTypes).toEqual(
      expect.arrayContaining(['dni', 'person_name', 'health_data']),
    );
    expect(document?.detectionSummary.entityCounts.dni).toBeUndefined();

    const job = await context.jobRepository.getJobById(body.job.id);

    expect(job?.anonymizationConfig?.enabledEntityTypes).not.toContain('dni');
    expect(JSON.stringify(context.auditService.list(100))).toContain('disabledEntityTypes');
  });

  it('applies replacement overrides and masking policy from a profile', async () => {
    const context = await createApp();
    const response = await upload(context, {
      profile: 'maximum',
      replacementOverrides: { email: 'remove' },
    });
    const preview = response.json<{ documents: { anonymizedPreview: string }[] }>().documents[0]
      ?.anonymizedPreview;

    expect(preview).not.toContain('persona@example.com');
    expect(preview).toContain('[PHONE REDACTADO]');
  });

  it.each([
    { categories: ['nope'] },
    { enabledEntityTypes: [] },
    { replacementOverrides: { dni: 'delete' } },
    'not-json{',
  ])('rejects an invalid config %j without storing anything', async (config) => {
    const context = await createApp();
    const response = await upload(context, config);

    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'invalid_anonymization_config' });
    expect(context.jobRepository.snapshot()).toBe(
      JSON.stringify({ detectedEntities: [], documents: [], jobs: [] }),
    );
  });
});
