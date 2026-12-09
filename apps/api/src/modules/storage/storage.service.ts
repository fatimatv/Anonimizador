import { createHmac, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export interface StoredFileRecord {
  storageKey: string;
  absolutePath: string;
}

export interface StoredFileEntry {
  modifiedAtMs: number;
  storageKey: string;
}

export class StorageService {
  constructor(
    private readonly rootPath: string,
    private readonly keySecret: string,
  ) {}

  async saveOriginal(input: {
    buffer: Buffer;
    extension: string;
    jobId: string;
    userId: string;
  }): Promise<StoredFileRecord> {
    const userHash = this.hashPathSegment(input.userId);
    const fileKey = `${randomUUID()}${input.extension}`;
    const relativeKey = path.posix.join(
      'users',
      userHash,
      'jobs',
      input.jobId,
      'original',
      fileKey,
    );
    const absolutePath = this.resolveStoragePath(relativeKey);

    await fs.mkdir(path.dirname(absolutePath), { recursive: true });
    await fs.writeFile(absolutePath, input.buffer, { flag: 'wx' });

    return {
      absolutePath,
      storageKey: relativeKey,
    };
  }

  async saveAnonymized(input: {
    buffer: Buffer;
    extension: string;
    originalStorageKey: string;
  }): Promise<StoredFileRecord> {
    const normalizedOriginalKey = input.originalStorageKey.replaceAll('\\', '/');

    // Accepts the key of the original or of a previous anonymized file, so the original
    // can be deleted early without breaking later manual edits.
    if (!/\/(?:original|anonymized)\/[^/]+$/u.test(normalizedOriginalKey)) {
      throw new Error('Storage key does not reference a job file');
    }

    const anonymizedKey = normalizedOriginalKey.replace(
      /\/(?:original|anonymized)\/[^/]+$/u,
      `/anonymized/${randomUUID()}${input.extension}`,
    );
    const absolutePath = this.resolveStoragePath(anonymizedKey);

    await fs.mkdir(path.dirname(absolutePath), { recursive: true });
    await fs.writeFile(absolutePath, input.buffer, { flag: 'wx' });

    return {
      absolutePath,
      storageKey: anonymizedKey,
    };
  }

  async read(storageKey: string): Promise<Buffer> {
    return await fs.readFile(this.resolveStoragePath(storageKey));
  }

  async delete(storageKey: string | null | undefined): Promise<void> {
    if (!storageKey) {
      return;
    }

    await fs.rm(this.resolveStoragePath(storageKey), { force: true });
  }

  /**
   * Deletes a file and proves it is gone. A failed removal throws so callers never
   * report a deletion that did not happen.
   */
  async deleteVerified(storageKey: string | null | undefined): Promise<void> {
    if (!storageKey) {
      return;
    }

    const absolutePath = this.resolveStoragePath(storageKey);

    await fs.rm(absolutePath, { force: true });

    if (await pathExists(absolutePath)) {
      throw new Error('File still present after deletion');
    }
  }

  /**
   * Removes the whole `users/{hash}/jobs/{jobId}` folder that contains the given key,
   * including any stray file that is no longer referenced by the database.
   */
  async deleteJobFolderForKey(storageKey: string | null | undefined): Promise<void> {
    const jobFolderKey = jobFolderKeyFor(storageKey);

    if (!jobFolderKey) {
      return;
    }

    const absolutePath = this.resolveStoragePath(jobFolderKey);

    await fs.rm(absolutePath, { force: true, recursive: true });

    if (await pathExists(absolutePath)) {
      throw new Error('Job folder still present after deletion');
    }
  }

  async exists(storageKey: string | null | undefined): Promise<boolean> {
    if (!storageKey) {
      return false;
    }

    return await pathExists(this.resolveStoragePath(storageKey));
  }

  async countFilesForJob(jobId: string): Promise<number> {
    const marker = `/jobs/${jobId}/`;

    return (await this.listFiles()).filter((entry) => `/${entry.storageKey}`.includes(marker))
      .length;
  }

  async listFiles(): Promise<StoredFileEntry[]> {
    const entries: StoredFileEntry[] = [];

    await this.walk(path.resolve(this.rootPath), '', entries);

    return entries;
  }

  /**
   * Deletes files that no database record references and that are older than the
   * grace period (covers crashes between writing a file and persisting its record).
   */
  async sweepOrphans(input: {
    graceMs: number;
    knownKeys: ReadonlySet<string>;
    now?: number;
  }): Promise<number> {
    const now = input.now ?? Date.now();
    let removed = 0;

    for (const entry of await this.listFiles()) {
      if (input.knownKeys.has(entry.storageKey) || now - entry.modifiedAtMs < input.graceMs) {
        continue;
      }

      await this.deleteVerified(entry.storageKey);
      removed += 1;
    }

    await this.pruneEmptyDirectories(path.resolve(this.rootPath), true);

    return removed;
  }

  private async walk(directory: string, relative: string, entries: StoredFileEntry[]) {
    let children;

    try {
      children = await fs.readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }

    for (const child of children) {
      const childRelative = relative ? `${relative}/${child.name}` : child.name;

      if (child.isDirectory()) {
        await this.walk(path.join(directory, child.name), childRelative, entries);
        continue;
      }

      const stats = await fs.stat(path.join(directory, child.name));

      entries.push({ modifiedAtMs: stats.mtimeMs, storageKey: childRelative });
    }
  }

  private async pruneEmptyDirectories(directory: string, isRoot: boolean): Promise<boolean> {
    let children;

    try {
      children = await fs.readdir(directory, { withFileTypes: true });
    } catch {
      return false;
    }

    let empty = true;

    for (const child of children) {
      if (child.isDirectory()) {
        const childEmpty = await this.pruneEmptyDirectories(
          path.join(directory, child.name),
          false,
        );

        empty = empty && childEmpty;
        continue;
      }

      empty = false;
    }

    if (empty && !isRoot) {
      await fs.rm(directory, { force: true, recursive: true });
    }

    return empty;
  }

  resolveStoragePath(storageKey: string): string {
    const normalizedKey = storageKey.replaceAll('\\', '/');

    if (normalizedKey.startsWith('/') || normalizedKey.includes('..')) {
      throw new Error('Invalid storage key');
    }

    const resolvedPath = path.resolve(this.rootPath, normalizedKey);
    const resolvedRoot = path.resolve(this.rootPath);

    if (!resolvedPath.startsWith(resolvedRoot + path.sep)) {
      throw new Error('Storage key escapes root');
    }

    return resolvedPath;
  }

  private hashPathSegment(value: string): string {
    return createHmac('sha256', this.keySecret).update(value).digest('hex').slice(0, 32);
  }
}

async function pathExists(absolutePath: string): Promise<boolean> {
  try {
    await fs.access(absolutePath);

    return true;
  } catch {
    return false;
  }
}

function jobFolderKeyFor(storageKey: string | null | undefined): string | null {
  if (!storageKey) {
    return null;
  }

  const match = /^(users\/[^/]+\/jobs\/[^/]+)\//u.exec(storageKey.replaceAll('\\', '/'));

  return match?.[1] ?? null;
}

export function createStorageServiceFromEnv(): StorageService {
  const storageRoot = process.env.TEMP_STORAGE_ROOT ?? path.resolve('tmp-storage');
  const keySecret =
    process.env.AUDIT_HASH_SECRET ??
    process.env.SESSION_SECRET ??
    'development-only-storage-secret';

  return new StorageService(storageRoot, keySecret);
}
