export type UserRole = 'admin' | 'operator' | 'reviewer';

export interface CurrentUser {
  email: string;
  id: string;
  isActive: boolean;
  role: UserRole;
}

export interface Job {
  /** True when the server stored nothing: results live only in this browser session. */
  ephemeral?: boolean;
  id: string;
  status: string;
  totalFiles: number;
  processedFiles?: number;
  failedFiles?: number;
  riskLevel?: string;
  expiresAt?: string | null;
}

export interface DetectionSummary {
  disabledEntityTypes?: string[];
  entityCounts: Record<string, number>;
  riskLevel: string;
  rulesVersion: string;
  totalEntities: number;
}

export interface DetectionItem {
  category: string;
  confidence: number;
  endOffset: number;
  entityType: string;
  id: string;
  previewMasked: string;
  replacementType: string;
  ruleId: string | null;
  startOffset: number;
}

export type AnonymizedOutputFormat = 'docx' | 'pdf' | 'txt';

export interface DocumentItem {
  anonymizedPreview?: string | null;
  detectionSummary?: DetectionSummary | null;
  detections?: DetectionItem[];
  fileSizeBytes: number;
  id: string;
  mimeType: string;
  status: string;
  validationSummary?: {
    anonymization?: {
      outputMimeType: string;
      replacementsApplied: number;
      rulesVersion?: string;
    };
    extension?: string;
    extraction?: {
      extractedTextHash: string;
      extractedTextLength: number;
    };
  };
}

export interface JobDetail {
  documents: DocumentItem[];
  job: Job;
}

export interface UploadResponse {
  documents: DocumentItem[];
  job: Job;
}

export interface DetectionsResponse {
  detections: DetectionItem[];
  document: {
    detectionSummary: DetectionSummary | null;
    id: string;
    status: string;
  };
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

const apiBase = (process.env.NEXT_PUBLIC_API_URL ?? '/backend').replace(/\/$/u, '');

export async function apiJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${apiBase}${path}`, {
    ...init,
    credentials: 'include',
    headers: {
      ...(!(init.body instanceof FormData) ? { 'content-type': 'application/json' } : {}),
      ...init.headers,
    },
  });

  if (!response.ok) {
    throw await apiErrorFrom(response);
  }

  return (await response.json()) as T;
}

export async function apiDownload(path: string): Promise<Blob> {
  const response = await fetch(`${apiBase}${path}`, {
    credentials: 'include',
  });

  if (!response.ok) {
    throw await apiErrorFrom(response);
  }

  return await response.blob();
}

export async function login(input: { email: string; password: string }) {
  return await apiJson<{ expiresAt: string; user: CurrentUser }>('/auth/login', {
    body: JSON.stringify(input),
    method: 'POST',
  });
}

export async function publicLogin() {
  return await apiJson<{ expiresAt: string; user: CurrentUser }>('/auth/public', {
    body: JSON.stringify({}),
    method: 'POST',
  });
}

export async function logout() {
  return await apiJson<{ ok: boolean }>('/auth/logout', {
    body: JSON.stringify({}),
    method: 'POST',
  });
}

export async function currentSession() {
  return await apiJson<{ user: CurrentUser }>('/auth/me');
}

export interface EntityGroupInfo {
  description: string;
  entityTypes: string[];
  id: string;
  label: string;
}

export interface AnonymizationProfileInfo {
  description: string;
  groups: string[];
  id: string;
  label: string;
  maskingPolicy: 'balanced' | 'strict';
}

export interface UploadLimits {
  anonymization?: {
    defaultMaskingPolicy: 'balanced' | 'strict';
    groups: EntityGroupInfo[];
    profiles: AnonymizationProfileInfo[];
  };
  maxBatchFiles: number;
  maxFileSizeMb: number;
  processingMode?: 'ephemeral' | 'persistent';
}

export interface UploadConfig {
  categories?: string[];
  maskingPolicy?: 'balanced' | 'strict';
  profile?: string;
}

export async function getUploadLimits() {
  return await apiJson<UploadLimits>('/uploads/limits');
}

export async function uploadBatch(files: File[], config?: UploadConfig) {
  const formData = new FormData();

  if (config) {
    formData.append('config', JSON.stringify(config));
  }

  for (const file of files) {
    formData.append('files', file);
  }

  return await apiJson<UploadResponse>('/uploads/batch', {
    body: formData,
    method: 'POST',
  });
}

export async function getJob(jobId: string) {
  return await apiJson<JobDetail>(`/jobs/${jobId}`);
}

export async function getDetections(documentId: string) {
  return await apiJson<DetectionsResponse>(`/documents/${documentId}/detections`);
}

export async function getAnonymizedPreview(documentId: string) {
  return await apiJson<{ document: { id: string; jobId: string; status: string }; text: string }>(
    `/review/documents/${documentId}/anonymized-preview`,
  );
}

export async function updateAnonymizedPreview(input: { documentId: string; text: string }) {
  return await apiJson<{ document: { id: string; jobId: string; status: string }; text: string }>(
    `/review/documents/${input.documentId}/anonymized-preview`,
    {
      body: JSON.stringify({ text: input.text }),
      method: 'PATCH',
    },
  );
}

export async function approveDocument(documentId: string) {
  return await apiJson<{ document: { id: string; status: string } }>(
    `/review/documents/${documentId}/approve`,
    {
      method: 'POST',
    },
  );
}

export async function rejectDocument(documentId: string) {
  return await apiJson<{ document: { id: string; status: string } }>(
    `/review/documents/${documentId}/reject`,
    {
      method: 'POST',
    },
  );
}

export async function downloadAnonymized(
  documentId: string,
  format: AnonymizedOutputFormat = 'txt',
) {
  return await apiDownload(`/documents/${documentId}/download-anonymized?format=${format}`);
}

export async function downloadJobZip(jobId: string, format: AnonymizedOutputFormat = 'txt') {
  return await apiDownload(`/jobs/${jobId}/download-anonymized-zip?format=${format}`);
}

/** Stateless: sends the anonymized texts, receives a ZIP, nothing is stored server-side. */
export async function renderBatchZip(input: {
  documents: Array<{ text: string }>;
  format: AnonymizedOutputFormat;
}) {
  const response = await fetch(`${apiBase}/documents/render-batch`, {
    body: JSON.stringify(input),
    credentials: 'include',
    headers: { 'content-type': 'application/json' },
    method: 'POST',
  });

  if (!response.ok) {
    throw await apiErrorFrom(response);
  }

  return await response.blob();
}

export async function renderAnonymizedText(input: {
  format: AnonymizedOutputFormat;
  originalPdf?: File;
  redactions?: Array<{ endOffset: number; startOffset: number }>;
  text: string;
}) {
  if (input.originalPdf) {
    const formData = new FormData();

    formData.append('format', input.format);
    formData.append('text', input.text);
    formData.append('redactions', JSON.stringify(input.redactions ?? []));
    formData.append('originalPdf', input.originalPdf);

    const response = await fetch(`${apiBase}/documents/render-anonymized`, {
      body: formData,
      credentials: 'include',
      method: 'POST',
    });

    if (!response.ok) {
      throw await apiErrorFrom(response);
    }

    return await response.blob();
  }

  const response = await fetch(`${apiBase}/documents/render-anonymized`, {
    body: JSON.stringify({
      format: input.format,
      redactions: input.redactions,
      text: input.text,
    }),
    credentials: 'include',
    headers: {
      'content-type': 'application/json',
    },
    method: 'POST',
  });

  if (!response.ok) {
    throw await apiErrorFrom(response);
  }

  return await response.blob();
}

export async function deleteJob(jobId: string) {
  return await apiJson<{ deletedDocuments: number; job: { id: string; status: string } }>(
    `/jobs/${jobId}`,
    {
      method: 'DELETE',
    },
  );
}

async function apiErrorFrom(response: Response): Promise<ApiError> {
  try {
    const body = (await response.json()) as { error?: string };

    return new ApiError(response.status, body.error ?? 'request_failed');
  } catch {
    return new ApiError(response.status, 'request_failed');
  }
}
