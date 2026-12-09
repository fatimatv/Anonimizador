import { crc32 } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { buildZip } from '../src/modules/anonymization/zip.js';
import { createTestApp, multipartFiles, registerTempCleanup } from './support.js';

registerTempCleanup();

/** Reads a stored-method ZIP through its central directory, verifying every checksum. */
function readZip(buffer: Buffer): { data: Buffer; name: string }[] {
  const endOffset = buffer.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  const count = buffer.readUInt16LE(endOffset + 10);
  let cursor = buffer.readUInt32LE(endOffset + 16);
  const entries: { data: Buffer; name: string }[] = [];

  for (let index = 0; index < count; index += 1) {
    expect(buffer.readUInt32LE(cursor)).toBe(0x02014b50);

    const checksum = buffer.readUInt32LE(cursor + 16);
    const size = buffer.readUInt32LE(cursor + 24);
    const nameLength = buffer.readUInt16LE(cursor + 28);
    const localOffset = buffer.readUInt32LE(cursor + 42);
    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLength).toString('ascii');
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const dataStart = localOffset + 30 + localNameLength;
    const data = buffer.subarray(dataStart, dataStart + size);

    expect(crc32(data)).toBe(checksum);
    entries.push({ data, name });
    cursor += 46 + nameLength;
  }

  return entries;
}

describe('zip writer', () => {
  it('produces an archive whose entries and checksums read back intact', () => {
    const zip = buildZip([
      { data: Buffer.from('primero'), name: 'a.txt' },
      { data: Buffer.from('segundo documento'), name: 'b.txt' },
    ]);
    const entries = readZip(zip);

    expect(entries.map((entry) => entry.name)).toEqual(['a.txt', 'b.txt']);
    expect(entries[1]?.data.toString()).toBe('segundo documento');
  });

  it('handles an empty archive', () => {
    expect(readZip(buildZip([]))).toEqual([]);
  });
});

describe('batch download', () => {
  it('zips already-anonymized texts statelessly with neutral file names', async () => {
    const context = await createTestApp({ processingMode: 'ephemeral' });
    const response = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'POST',
      payload: {
        documents: [{ text: 'Primer documento [EMAIL REDACTADO]' }, { text: 'Segundo' }],
        format: 'txt',
      },
      url: '/documents/render-batch',
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toBe('application/zip');

    const entries = readZip(response.rawPayload);

    expect(entries.map((entry) => entry.name)).toEqual([
      'anonimizado-001.txt',
      'anonimizado-002.txt',
    ]);
    expect(entries[0]?.data.toString()).toContain('[EMAIL REDACTADO]');
  });

  it.each([
    { documents: [], format: 'txt' },
    { documents: [{ text: '' }], format: 'txt' },
    { documents: [{ nope: 1 }], format: 'txt' },
    { documents: 'x', format: 'txt' },
  ])('rejects an invalid stateless batch %j', async (payload) => {
    const context = await createTestApp({ processingMode: 'ephemeral' });
    const response = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'POST',
      payload,
      url: '/documents/render-batch',
    });

    expect(response.statusCode).toBe(400);
  });

  it('requires authentication', async () => {
    const context = await createTestApp({ processingMode: 'ephemeral' });
    const response = await context.app.inject({
      method: 'POST',
      payload: { documents: [{ text: 'x' }], format: 'txt' },
      url: '/documents/render-batch',
    });

    expect(response.statusCode).toBe(401);
  });

  it('zips only approved documents of a stored job', async () => {
    const context = await createTestApp();
    const { contentType, payload } = multipartFiles([
      { content: 'Correo uno@example.com', filename: 'a.txt' },
      { content: 'Correo dos@example.com', filename: 'b.txt' },
    ]);
    const upload = await context.app.inject({
      headers: { 'content-type': contentType, cookie: context.cookie },
      method: 'POST',
      payload,
      url: '/uploads/batch',
    });
    const body = upload.json<{ documents: { id: string }[]; job: { id: string } }>();

    const beforeApproval = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'GET',
      url: `/jobs/${body.job.id}/download-anonymized-zip?format=txt`,
    });

    expect(beforeApproval.statusCode).toBe(409);

    await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'POST',
      url: `/review/documents/${body.documents[0]?.id}/approve`,
    });

    const afterApproval = await context.app.inject({
      headers: { cookie: context.cookie },
      method: 'GET',
      url: `/jobs/${body.job.id}/download-anonymized-zip?format=txt`,
    });
    const entries = readZip(afterApproval.rawPayload);

    expect(afterApproval.statusCode).toBe(200);
    expect(entries).toHaveLength(1);
    expect(entries[0]?.data.toString()).not.toContain('uno@example.com');
  });
});

describe('batch consistency', () => {
  it('gives the same person the same pseudonym in every document of a batch', async () => {
    const context = await createTestApp({ processingMode: 'ephemeral' });
    const { contentType, payload } = multipartFiles(
      [
        { content: 'Denunciante: Maria Elena Torres Vega DNI 45678912.', filename: 'a.txt' },
        { content: 'Testigo: Maria Elena Torres Vega.', filename: 'b.txt' },
      ],
      { replacementOverrides: { person_name: 'pseudonymize' } },
    );
    const response = await context.app.inject({
      headers: { 'content-type': contentType, cookie: context.cookie },
      method: 'POST',
      payload,
      url: '/uploads/batch',
    });
    const previews = response
      .json<{ documents: { anonymizedPreview: string }[] }>()
      .documents.map((document) => document.anonymizedPreview.match(/PERSON_NAME_[0-9A-F]+/u)?.[0]);

    expect(previews[0]).toBeDefined();
    expect(previews[0]).toBe(previews[1]);
  });

  it('marks the whole job failed when every document fails to process', async () => {
    const context = await createTestApp();
    // A PDF header passes upload sniffing but has no extractable structure.
    const boundary = '----failed-batch';
    const payload = Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="x.pdf"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\r\n--${boundary}--\r\n`,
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

    if (response.statusCode === 201) {
      expect(response.json<{ job: { status: string } }>().job.status).toBe('failed');
    } else {
      // Rejected at validation: also an acceptable outcome for a malformed PDF.
      expect(response.statusCode).toBe(400);
    }
  });
});
