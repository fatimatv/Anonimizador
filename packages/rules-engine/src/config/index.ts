import type { EntityType, ReplacementType } from '../types/index.js';

export const ENTITY_TYPES = [
  'person_name',
  'organization',
  'dni',
  'passport',
  'foreigner_card',
  'ruc',
  'email',
  'phone',
  'address',
  'bank_account',
  'credit_card',
  'health_data',
  'biometric_data',
  'minor_data',
  'location_data',
  'license_plate',
  'ip_address',
  'url',
  'case_number',
  'signature',
  'other',
] as const satisfies readonly EntityType[];

export const REPLACEMENT_TYPES = [
  'redact',
  'mask',
  'pseudonymize',
  'remove',
] as const satisfies readonly ReplacementType[];

export type MaskingPolicy = 'balanced' | 'strict';

export interface EntityGroup {
  description: string;
  entityTypes: readonly EntityType[];
  id: EntityGroupId;
  label: string;
}

export type EntityGroupId =
  | 'contact'
  | 'financial'
  | 'identity'
  | 'organizations'
  | 'procedural'
  | 'sensitive';

/** User-facing categories. Every entity type belongs to exactly one group. */
export const ENTITY_GROUPS: readonly EntityGroup[] = [
  {
    description: 'Nombres de personas, DNI, pasaporte, carné de extranjería y firmas.',
    entityTypes: ['person_name', 'dni', 'passport', 'foreigner_card', 'signature'],
    id: 'identity',
    label: 'Identidad',
  },
  {
    description: 'Correos, teléfonos, direcciones, ubicaciones, IP y URLs.',
    entityTypes: ['email', 'phone', 'address', 'location_data', 'ip_address', 'url'],
    id: 'contact',
    label: 'Contacto y ubicación',
  },
  {
    description: 'Cuentas bancarias, tarjetas y RUC.',
    entityTypes: ['bank_account', 'credit_card', 'ruc'],
    id: 'financial',
    label: 'Financiero',
  },
  {
    description: 'Salud, datos biométricos y datos de menores de edad.',
    entityTypes: ['health_data', 'biometric_data', 'minor_data'],
    id: 'sensitive',
    label: 'Datos sensibles',
  },
  {
    description: 'Empresas e instituciones privadas.',
    entityTypes: ['organization'],
    id: 'organizations',
    label: 'Organizaciones',
  },
  {
    description: 'Números de expediente y placas vehiculares.',
    entityTypes: ['case_number', 'license_plate', 'other'],
    id: 'procedural',
    label: 'Expedientes y placas',
  },
];

export type AnonymizationProfileId = 'balanced' | 'custom' | 'direct_identifiers' | 'maximum';

export interface AnonymizationProfile {
  description: string;
  groups: readonly EntityGroupId[];
  id: Exclude<AnonymizationProfileId, 'custom'>;
  label: string;
  maskingPolicy: MaskingPolicy;
}

export const ANONYMIZATION_PROFILES: readonly AnonymizationProfile[] = [
  {
    description: 'Todas las categorías, con reemplazo de redacción total.',
    groups: ['identity', 'contact', 'financial', 'sensitive', 'organizations', 'procedural'],
    id: 'maximum',
    label: 'Máxima protección',
    maskingPolicy: 'strict',
  },
  {
    description: 'Todas las categorías, conservando sufijos mínimos para revisión.',
    groups: ['identity', 'contact', 'financial', 'sensitive', 'organizations', 'procedural'],
    id: 'balanced',
    label: 'Equilibrado',
    maskingPolicy: 'balanced',
  },
  {
    description: 'Solo identificadores directos: identidad, contacto, financiero y sensibles.',
    groups: ['identity', 'contact', 'financial', 'sensitive'],
    id: 'direct_identifiers',
    label: 'Solo identificadores directos',
    maskingPolicy: 'balanced',
  },
];

/** Fully resolved configuration that the pipeline consumes and the job persists. */
export interface AnonymizationConfig {
  enabledEntityTypes: EntityType[];
  maskingPolicy: MaskingPolicy;
  replacementOverrides: Partial<Record<EntityType, ReplacementType>>;
}

export type AnonymizationConfigResult =
  | { config: AnonymizationConfig; ok: true }
  | { error: 'invalid_anonymization_config'; ok: false };

export function defaultAnonymizationConfig(
  maskingPolicy: MaskingPolicy = 'balanced',
): AnonymizationConfig {
  return {
    enabledEntityTypes: [...ENTITY_TYPES],
    maskingPolicy,
    replacementOverrides: {},
  };
}

export function entityTypesForGroups(groupIds: readonly string[]): EntityType[] | null {
  const types = new Set<EntityType>();

  for (const groupId of groupIds) {
    const group = ENTITY_GROUPS.find((candidate) => candidate.id === groupId);

    if (!group) {
      return null;
    }

    for (const entityType of group.entityTypes) {
      types.add(entityType);
    }
  }

  return ENTITY_TYPES.filter((entityType) => types.has(entityType));
}

/**
 * Validates untrusted input (a multipart field) and resolves it to a full configuration.
 * Precedence: explicit `enabledEntityTypes` > `categories` > `profile` > everything enabled.
 */
export function resolveAnonymizationConfig(
  input: unknown,
  defaultMaskingPolicy: MaskingPolicy = 'balanced',
): AnonymizationConfigResult {
  if (input === undefined || input === null) {
    return { config: defaultAnonymizationConfig(defaultMaskingPolicy), ok: true };
  }

  if (typeof input !== 'object' || Array.isArray(input)) {
    return invalid();
  }

  const raw = input as Record<string, unknown>;
  let maskingPolicy = defaultMaskingPolicy;
  let enabled: EntityType[] | null = null;

  if (raw.profile !== undefined) {
    const profile = ANONYMIZATION_PROFILES.find((candidate) => candidate.id === raw.profile);

    if (!profile && raw.profile !== 'custom') {
      return invalid();
    }

    if (profile) {
      maskingPolicy = profile.maskingPolicy;
      enabled = entityTypesForGroups(profile.groups);
    }
  }

  if (raw.categories !== undefined) {
    if (!isStringArray(raw.categories)) {
      return invalid();
    }

    enabled = entityTypesForGroups(raw.categories);

    if (!enabled) {
      return invalid();
    }
  }

  if (raw.enabledEntityTypes !== undefined) {
    if (!isStringArray(raw.enabledEntityTypes) || !raw.enabledEntityTypes.every(isEntityType)) {
      return invalid();
    }

    const requested = new Set<string>(raw.enabledEntityTypes);

    enabled = ENTITY_TYPES.filter((entityType) => requested.has(entityType));
  }

  if (raw.maskingPolicy !== undefined) {
    if (raw.maskingPolicy !== 'balanced' && raw.maskingPolicy !== 'strict') {
      return invalid();
    }

    maskingPolicy = raw.maskingPolicy;
  }

  const replacementOverrides: Partial<Record<EntityType, ReplacementType>> = {};

  if (raw.replacementOverrides !== undefined) {
    if (
      typeof raw.replacementOverrides !== 'object' ||
      raw.replacementOverrides === null ||
      Array.isArray(raw.replacementOverrides)
    ) {
      return invalid();
    }

    for (const [entityType, replacement] of Object.entries(raw.replacementOverrides)) {
      if (!isEntityType(entityType) || !isReplacementType(replacement)) {
        return invalid();
      }

      replacementOverrides[entityType] = replacement;
    }
  }

  const enabledEntityTypes = enabled ?? [...ENTITY_TYPES];

  // Anonymizing nothing is never what a user wants and would produce a "clean" document
  // that still contains every identifier.
  if (enabledEntityTypes.length === 0) {
    return invalid();
  }

  return { config: { enabledEntityTypes, maskingPolicy, replacementOverrides }, ok: true };
}

export function disabledEntityTypes(config: AnonymizationConfig): EntityType[] {
  const enabled = new Set<EntityType>(config.enabledEntityTypes);

  return ENTITY_TYPES.filter((entityType) => !enabled.has(entityType));
}

function invalid(): AnonymizationConfigResult {
  return { error: 'invalid_anonymization_config', ok: false };
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isEntityType(value: unknown): value is EntityType {
  return typeof value === 'string' && (ENTITY_TYPES as readonly string[]).includes(value);
}

function isReplacementType(value: unknown): value is ReplacementType {
  return typeof value === 'string' && (REPLACEMENT_TYPES as readonly string[]).includes(value);
}
