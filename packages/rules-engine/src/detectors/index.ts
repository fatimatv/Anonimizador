import { createHash, createHmac } from 'node:crypto';
import { ENTITY_TYPES as ALL_ENTITY_TYPES } from '../config/index.js';
import type {
  DetectionResult,
  EntityCategory,
  EntityType,
  ReplacementType,
  RiskLevel,
} from '../types/index.js';

interface DetectorRule {
  category: EntityCategory;
  confidence: number;
  entityType: EntityType;
  pattern: RegExp;
  replacementType: ReplacementType;
  ruleId: string;
  transformMatch?: (match: RegExpExecArray) => string;
  validate?: (value: string, match: RegExpExecArray, text: string) => boolean;
}

export interface DetectionSummary {
  /** Entity types that were NOT analyzed because the user turned them off. */
  disabledEntityTypes?: EntityType[];
  entityCounts: Partial<Record<EntityType, number>>;
  riskLevel: RiskLevel;
  totalEntities: number;
}

export interface DetectionEngineResult {
  detections: DetectionResult[];
  summary: DetectionSummary;
}

export interface DetectionEngineOptions {
  /**
   * Entity types to detect. Omit to detect every type. Disabled types are never evaluated,
   * so no hash or preview is computed for them and they cannot win overlap resolution.
   */
  enabledEntityTypes?: readonly EntityType[];
  hashSecret?: string;
  /** Overrides the default replacement strategy of a rule for the given entity types. */
  replacementOverrides?: Partial<Record<EntityType, ReplacementType>>;
}

function isEntityEnabled(entityType: EntityType, options: DetectionEngineOptions): boolean {
  return !options.enabledEntityTypes || options.enabledEntityTypes.includes(entityType);
}

function effectiveReplacement(
  entityType: EntityType,
  defaultReplacement: ReplacementType,
  options: DetectionEngineOptions,
): ReplacementType {
  return options.replacementOverrides?.[entityType] ?? defaultReplacement;
}

export const RULES_ENGINE_VERSION = 'local-rules-v1';

const dictionaryRules: DetectorRule[] = [
  dictionaryRule('health_data', 'sensitive_data', 'redact', 'health-data-dictionary', [
    'historia clinica',
    'historia clínica',
    'vih',
    'cancer',
    'cáncer',
    'tratamiento medico',
    'tratamiento médico',
    'discapacidad',
    'salud mental',
  ]),
  dictionaryRule('biometric_data', 'sensitive_data', 'redact', 'biometric-data-dictionary', [
    'huella dactilar',
    'biometrico',
    'biométrico',
    'reconocimiento facial',
  ]),
  dictionaryRule('minor_data', 'sensitive_data', 'redact', 'minor-data-context', [
    'menor de edad',
    'niño',
    'niña',
    'adolescente',
    'infante',
  ]),
];

// Context rules replace the former bare keywords ("diagnostico", "enfermedad", "menor", "iris"),
// which flagged harmless text ("menor cuantia") and left the real data ("diabetes") visible.
const contextualSensitiveRules: DetectorRule[] = [
  {
    category: 'sensitive_data',
    confidence: 0.8,
    entityType: 'health_data',
    pattern:
      /\b(?:diagn[oó]stico\s+(?:de|:)|diagnosticad[oa]\s+(?:con|de)|padece(?:\s+de)?|sufre(?:\s+de)?|enfermedad\s+de|tratamiento\s+(?:de|contra|por))\s+([^\n.;,]{3,60}?)(?=\s*(?:[.;,\n]|$)|\s(?:y|e|desde|que|con|segun|según)\s)/giu,
    replacementType: 'redact',
    ruleId: 'health-diagnosis-context-v1',
    transformMatch: (match) => match[1]?.trim() ?? match[0],
  },
  {
    category: 'sensitive_data',
    confidence: 0.76,
    entityType: 'minor_data',
    pattern:
      /\b(?:el|la|un|una|del|al)\s+(menor)\b(?!\s+(?:cuant[ií]a|jerarqu[ií]a|a\b|que\b|o\s+igual|de\s+(?:los|las|lo|la)\b|valor|precio|plazo|entre))/giu,
    replacementType: 'redact',
    ruleId: 'minor-article-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
  },
  {
    category: 'sensitive_data',
    confidence: 0.8,
    entityType: 'biometric_data',
    pattern: /\b(?:escaneo|lectura|reconocimiento|patr[oó]n)\s+(?:de|del)\s+(iris)\b/giu,
    replacementType: 'redact',
    ruleId: 'biometric-iris-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
  },
];

const regexRules: DetectorRule[] = [
  {
    category: 'identifier',
    confidence: 0.98,
    entityType: 'email',
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu,
    replacementType: 'mask',
    ruleId: 'email-regex-v1',
    validate: (_value, match, text) => !isPublicInstitutionalContactMatch(match, text),
  },
  {
    category: 'identifier',
    confidence: 0.96,
    entityType: 'ruc',
    pattern: /\b10\d{9}\b/gu,
    replacementType: 'mask',
    ruleId: 'peru-natural-person-ruc-regex-v1',
    validate: isLikelyPeruRuc,
  },
  {
    category: 'identifier',
    confidence: 0.94,
    entityType: 'dni',
    pattern:
      /\b(?:dni|documento\s+nacional\s+de\s+identidad|doc\.?\s+identidad)[:.\s-]*(\d{8})\b/giu,
    replacementType: 'mask',
    ruleId: 'peru-dni-context-v2',
    transformMatch: (match) => match[1] ?? match[0],
    validate: isLikelyPeruDni,
  },
  {
    category: 'identifier',
    confidence: 0.68,
    entityType: 'dni',
    pattern: /\b\d{8}\b/gu,
    replacementType: 'mask',
    ruleId: 'peru-dni-regex-v2',
    validate: isLikelyPeruDni,
  },
  {
    category: 'identifier',
    confidence: 0.94,
    entityType: 'credit_card',
    pattern: /\b(?:\d[ -]?){13,19}\b/gu,
    replacementType: 'mask',
    ruleId: 'credit-card-luhn-v1',
    transformMatch: (match) => match[0].replace(/[ -]/gu, ''),
    validate: isLikelyCreditCard,
  },
  {
    category: 'identifier',
    confidence: 0.9,
    entityType: 'ip_address',
    pattern:
      /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b/gu,
    replacementType: 'mask',
    ruleId: 'ipv4-regex-v1',
  },
  {
    category: 'confidential_data',
    confidence: 0.88,
    entityType: 'url',
    pattern: /\bhttps?:\/\/[^\s<>"']+/giu,
    replacementType: 'redact',
    ruleId: 'url-regex-v1',
    validate: (_value, match, text) => !isPublicInstitutionalContactMatch(match, text),
  },
  {
    category: 'identifier',
    confidence: 0.86,
    entityType: 'phone',
    pattern: /(?:\+?51[\s-]?)?\b9\d{2}[\s-]?\d{3}[\s-]?\d{3}\b/gu,
    replacementType: 'mask',
    ruleId: 'peru-mobile-phone-regex-v1',
  },
  {
    // Landlines without a label: Lima is 01 + 7 digits, provinces 0XX + 6 digits.
    category: 'identifier',
    confidence: 0.8,
    entityType: 'phone',
    pattern:
      /(?<![\d.,/-])(?:\(?01\)?[\s-]?\d{3}[\s-]?\d{4}|\(?0[2-8]\d\)?[\s-]?\d{3}[\s-]?\d{3})(?![\d.,/-]?\d)/gu,
    replacementType: 'mask',
    ruleId: 'peru-landline-phone-regex-v1',
    validate: (_value, match, text) => !isPublicInstitutionalContactMatch(match, text),
  },
  {
    category: 'identifier',
    confidence: 0.84,
    entityType: 'phone',
    pattern:
      /\b(?:tel[eé]fono|telefono|telf\.?|tel\.?|celular|m[oó]vil|movil|fax)[:.\s-]*(\+?\(?(?:\d[\s().-]{0,2}){5,12}\d)\b/giu,
    replacementType: 'mask',
    ruleId: 'phone-context-regex-v1',
    transformMatch: (match) => match[1]?.trim() ?? match[0],
    validate: (value, match, text) =>
      isLikelyPhoneNumber(value) && !isPublicInstitutionalContactMatch(match, text),
  },
  {
    category: 'identifier',
    confidence: 0.84,
    entityType: 'foreigner_card',
    pattern: /\b(?:ce|carn[eé]\s+de\s+extranjer[ií]a)[:\s-]*(\d{9,12})\b/giu,
    replacementType: 'mask',
    ruleId: 'foreigner-card-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
  },
  {
    category: 'identifier',
    confidence: 0.82,
    entityType: 'passport',
    pattern: /\b(?:pasaporte|passport)[:\s-]*([A-Z0-9]{6,12})\b/giu,
    replacementType: 'mask',
    ruleId: 'passport-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
  },
  {
    category: 'confidential_data',
    confidence: 0.82,
    entityType: 'bank_account',
    pattern: /\b(?:cci|cuenta(?:\s+bancaria)?)[:\s-]*(\d{10,20})\b/giu,
    replacementType: 'mask',
    ruleId: 'bank-account-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
    validate: isLikelyBankAccount,
  },
  {
    category: 'confidential_data',
    confidence: 0.88,
    entityType: 'bank_account',
    pattern: /\b(?:cci|c[oó]digo\s+de\s+cuenta\s+interbancaria)[:\s-]*(\d{20})\b/giu,
    replacementType: 'mask',
    ruleId: 'peru-cci-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
    validate: isLikelyBankAccount,
  },
  {
    category: 'personal_data',
    confidence: 0.78,
    entityType: 'address',
    pattern:
      /\b(?:av\.?|avenida|calle|jr\.?|jir[oó]n|pasaje|mz\.?|manzana)\s+[A-ZÁÉÍÓÚÑ0-9][^\n,;.]{3,80}/giu,
    replacementType: 'redact',
    ruleId: 'address-context-v1',
    validate: (_value, match, text) => !isPublicInstitutionalContactMatch(match, text),
  },
  {
    category: 'identifier',
    confidence: 0.76,
    entityType: 'license_plate',
    pattern:
      /\b(?:placa|matr[ií]cula(?:\s+vehicular)?|veh[ií]culo\s+placa)[:\s-]*([A-Z0-9]{3}-[A-Z0-9]{3})\b/giu,
    replacementType: 'mask',
    ruleId: 'license-plate-regex-v1',
    transformMatch: (match) => match[1] ?? match[0],
  },
  {
    category: 'confidential_data',
    confidence: 0.72,
    entityType: 'signature',
    pattern: /\b(?:firma|firmado\s+por)[:\s-]+[A-ZÁÉÍÓÚÑ][A-ZÁÉÍÓÚÑa-záéíóúñ\s]{3,60}/giu,
    replacementType: 'redact',
    ruleId: 'signature-context-v1',
  },
  {
    category: 'personal_data',
    confidence: 0.72,
    entityType: 'location_data',
    pattern: /\b(?:ubicado\s+en|domicilio\s+en|reside\s+en)\s+[A-ZÁÉÍÓÚÑ][^\n,;.]{3,80}/giu,
    replacementType: 'redact',
    ruleId: 'location-context-v1',
  },
  {
    category: 'personal_data',
    confidence: 0.82,
    entityType: 'person_name',
    pattern:
      /\b(?:agraviado|agraviada|apoderado|apoderada|administrado|administrada|consumidor|consumidora|denunciante|denunciado|denunciada|demandante|demandado|demandada|imputado|imputada|investigado|investigada|quejoso|quejosa|reclamante|solicitante|titular|representante|testigo)[:\s.-]+([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+(?:[ \t]+[A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+){1,5})\b/giu,
    replacementType: 'redact',
    ruleId: 'legal-person-name-context-v1',
    transformMatch: (match) => trimNameTail(match[1] ?? match[0]),
    validate: (value, match, text) =>
      isLikelyPersonName(value) &&
      !isNonPersonalCoverFieldMatch(match, text) &&
      !lineHasPeruLegalEntitySuffixMatch(match, text) &&
      !isFollowedByPeruLegalEntitySuffixMatch(match, text),
  },
  {
    category: 'personal_data',
    confidence: 0.74,
    entityType: 'person_name',
    pattern:
      /\b(?:sr\.?|sra\.?|se[ñn]or(?:a)?|nombre|nombres|apellidos?)[:\s]+([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+(?:[ \t]+[A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+){1,4})\b/giu,
    replacementType: 'redact',
    ruleId: 'person-name-context-v1',
    transformMatch: (match) => trimNameTail(match[1] ?? match[0]),
    validate: isLikelyPersonName,
  },
  {
    // "el senor Ore", "la senora Quispe": a lone surname after an honorific is a person.
    category: 'personal_data',
    confidence: 0.8,
    entityType: 'person_name',
    pattern:
      /\b(?:se[ñn]or(?:a|ita)?|sr\.?|sra\.?|srta\.?|don|do[ñn]a)[ \t]+([A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑáéíóúüñ'-]+(?:(?:[ \t]+(?:de|del|la|las|los|van|von))*[ \t]+[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑáéíóúüñ'-]+){0,4})/giu,
    replacementType: 'redact',
    ruleId: 'honorific-surname-v1',
    transformMatch: (match) => capitalizedPrefix(match[1] ?? ''),
    validate: isLikelyHonorificName,
  },
  {
    category: 'confidential_data',
    confidence: 0.76,
    entityType: 'organization',
    pattern:
      /\b(?:empresa|raz[oó]n\s+social|proveedor|entidad|empleador|contratista|instituci[oó]n|persona\s+jur[ií]dica)[:\s.-]+([A-ZÁÉÍÓÚÜÑ0-9][A-ZÁÉÍÓÚÜÑa-záéíóúüñ0-9&'.-]+(?:[ \t]+[A-ZÁÉÍÓÚÜÑ0-9][A-ZÁÉÍÓÚÜÑa-záéíóúüñ0-9&'.-]+){1,8}?)(?=\s+(?:con\s+)?ruc\b|[.;,\n]|$)/giu,
    replacementType: 'pseudonymize',
    ruleId: 'organization-context-v1',
    transformMatch: (match) => match[1] ?? match[0],
    validate: isLikelyOrganization,
  },
];

export function detectSensitiveEntities(
  text: string,
  options: DetectionEngineOptions = {},
): DetectionEngineResult {
  const firstPass = resolveOverlaps([
    ...runRules(text, regexRules, options),
    ...runRules(text, dictionaryRules, options),
    ...runRules(text, contextualSensitiveRules, options),
    ...detectLegalNamedEntities(text, options),
    ...detectStandalonePersonNames(text, options),
    ...detectNameLists(text, options),
  ]);
  const detections = resolveOverlaps([
    ...firstPass,
    ...detectNameCoreferences(text, firstPass, options),
  ]);

  const summary = summarizeDetections(detections);
  const enabled = options.enabledEntityTypes;

  if (enabled) {
    const disabled = ALL_ENTITY_TYPES.filter((entityType) => !enabled.includes(entityType));

    if (disabled.length > 0) {
      summary.disabledEntityTypes = disabled;
    }
  }

  return {
    detections,
    summary,
  };
}

export function summarizeDetections(detections: readonly DetectionResult[]): DetectionSummary {
  const entityCounts: Partial<Record<EntityType, number>> = {};

  for (const detection of detections) {
    entityCounts[detection.entityType] = (entityCounts[detection.entityType] ?? 0) + 1;
  }

  return {
    entityCounts,
    riskLevel: calculateRiskLevel(detections),
    totalEntities: detections.length,
  };
}

function runRules(
  text: string,
  rules: readonly DetectorRule[],
  options: DetectionEngineOptions,
): DetectionResult[] {
  const detections: DetectionResult[] = [];

  for (const rule of rules) {
    if (!isEntityEnabled(rule.entityType, options)) {
      continue;
    }

    const replacementType = effectiveReplacement(rule.entityType, rule.replacementType, options);
    const pattern = cloneGlobalRegex(rule.pattern);
    let match: RegExpExecArray | null;

    while ((match = pattern.exec(text)) !== null) {
      const rawValue = rule.transformMatch?.(match) ?? match[0];

      if (rawValue.length === 0 || rule.validate?.(rawValue, match, text) === false) {
        continue;
      }

      const offsets = resolveOffsets(match, rawValue);
      const contextWindow = text.slice(
        Math.max(0, offsets.startOffset - 24),
        offsets.endOffset + 24,
      );

      detections.push({
        category: rule.category,
        confidence: rule.confidence,
        contextWindowHash: hashValue(contextWindow, options.hashSecret),
        endOffset: offsets.endOffset,
        entityType: rule.entityType,
        previewMasked: maskPreview(rawValue, replacementType, rule.entityType),
        rawValueHash: hashValue(
          rule.entityType === 'person_name' ? canonicalNameForHash(rawValue) : rawValue,
          options.hashSecret,
        ),
        replacementType,
        ruleId: rule.ruleId,
        startOffset: offsets.startOffset,
      });
    }
  }

  return detections;
}

function detectLegalNamedEntities(
  text: string,
  options: DetectionEngineOptions,
): DetectionResult[] {
  const detections: DetectionResult[] = [];

  if (!isEntityEnabled('person_name', options)) {
    return detections;
  }

  const nameReplacement = effectiveReplacement('person_name', 'redact', options);
  const partyLinePattern =
    /^(?:\s*)(?:agraviado|agraviada|denunciante|denunciado|denunciada|demandante|demandado|demandada|imputado|imputada|quejoso|quejosa|representante|testigo)\s*[:.-]\s*([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑ' -]{5,80})$/gimu;
  let match: RegExpExecArray | null;

  while ((match = partyLinePattern.exec(text)) !== null) {
    const rawValue = titleCaseName((match[1] ?? '').trim());

    if (!isLikelyPersonName(rawValue)) {
      continue;
    }

    const offsets = resolveOffsets(match, match[1] ?? match[0]);
    const contextWindow = text.slice(Math.max(0, offsets.startOffset - 24), offsets.endOffset + 24);

    detections.push({
      category: 'personal_data',
      confidence: 0.86,
      contextWindowHash: hashValue(contextWindow, options.hashSecret),
      endOffset: offsets.endOffset,
      entityType: 'person_name',
      previewMasked: maskPreview(rawValue, nameReplacement, 'person_name'),
      rawValueHash: hashValue(canonicalNameForHash(rawValue), options.hashSecret),
      replacementType: nameReplacement,
      ruleId: 'legal-party-line-ner-v1',
      startOffset: offsets.startOffset,
    });
  }

  const judicialSignaturePattern =
    /^\s*([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑ' -]{5,80})\s*\n\s*(?:relator(?:a)?|juez|jueza|magistrad[oa]|secretari[oa]|vocal|ponente|árbitro|arbitro)\b/gimu;

  while ((match = judicialSignaturePattern.exec(text)) !== null) {
    const rawValue = titleCaseName((match[1] ?? '').trim());

    if (!isLikelyPersonName(rawValue)) {
      continue;
    }

    const offsets = resolveOffsets(match, match[1] ?? match[0]);
    const contextWindow = text.slice(Math.max(0, offsets.startOffset - 24), offsets.endOffset + 24);

    detections.push({
      category: 'personal_data',
      confidence: 0.84,
      contextWindowHash: hashValue(contextWindow, options.hashSecret),
      endOffset: offsets.endOffset,
      entityType: 'person_name',
      previewMasked: maskPreview(rawValue, nameReplacement, 'person_name'),
      rawValueHash: hashValue(canonicalNameForHash(rawValue), options.hashSecret),
      replacementType: nameReplacement,
      ruleId: 'legal-judicial-signature-name-v1',
      startOffset: offsets.startOffset,
    });
  }

  const attributionNamePattern =
    /^\s*([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+(?:[ \t]+[A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+){1,4})\s*\n\s*(?:coordinador(?:a)?|director(?:a)?|gerente|jefe|jefa|profesor(?:a)?|docente|investigador(?:a)?|consultor(?:a)?|abogad[oa]|especialista|responsable|representante|presidente|secretari[oa])\b/gimu;

  while ((match = attributionNamePattern.exec(text)) !== null) {
    const rawValue = (match[1] ?? '').trim();

    if (!isLikelyPersonName(rawValue)) {
      continue;
    }

    const offsets = resolveOffsets(match, match[1] ?? match[0]);
    const contextWindow = text.slice(Math.max(0, offsets.startOffset - 24), offsets.endOffset + 24);

    detections.push({
      category: 'personal_data',
      confidence: 0.8,
      contextWindowHash: hashValue(contextWindow, options.hashSecret),
      endOffset: offsets.endOffset,
      entityType: 'person_name',
      previewMasked: maskPreview(rawValue, nameReplacement, 'person_name'),
      rawValueHash: hashValue(canonicalNameForHash(rawValue), options.hashSecret),
      replacementType: nameReplacement,
      ruleId: 'attribution-title-name-v1',
      startOffset: offsets.startOffset,
    });
  }

  return detections;
}

const HONORIFIC_BEFORE_SURNAME =
  /(?:sr\.?|sra\.?|srta\.?|se[ñn]or(?:a|ita)?|don|do[ñn]a|dr\.?|dra\.?|doctor(?:a)?|abogad[oa]|testigo|ciudadan[oa]|investigad[oa]|denunciad[oa]|demandad[oa]|agraviad[oa])\s+$/iu;

const FOLD_FROM = 'áàäâéèëêíìïîóòöôúùüûñÁÀÄÂÉÈËÊÍÌÏÎÓÒÖÔÚÙÜÛÑ';
const FOLD_TO = 'aaaaeeeeiiiioooouuuunAAAAEEEEIIIIOOOOUUUUN';

/** Lowercase and strip accents while keeping every character at the same offset. */
const NAME_TAIL_LABELS = new Set([
  'dni',
  'ruc',
  'ce',
  'pasaporte',
  'identificado',
  'identificada',
  'domiciliado',
  'domiciliada',
  'con',
  'y',
  'e',
  'de',
  'del',
]);

/** "Maria Torres DNI" is a name followed by a document label, not a four-word name. */
function trimNameTail(value: string): string {
  let trimmed = value.trimEnd();

  for (;;) {
    const lastSpace = Math.max(trimmed.lastIndexOf(' '), trimmed.lastIndexOf('\t'));

    if (lastSpace === -1) {
      return trimmed;
    }

    const lastToken = trimmed.slice(lastSpace + 1);

    // Context rules run case-insensitively, so lowercase words can ride along after a real
    // name ("Javier Vidal Olcese en un"): a proper name never ends in a lowercase word.
    if (!NAME_TAIL_LABELS.has(foldForMatching(lastToken)) && startsUppercaseOrDigit(lastToken)) {
      return trimmed;
    }

    trimmed = trimmed.slice(0, lastSpace).trimEnd();
  }
}

const TITLE_WORDS = new Set([
  'ABOGADA',
  'ABOGADO',
  'ALCALDE',
  'ARBITRO',
  'CONGRESISTA',
  'CONSUMIDOR',
  'CONSUMIDORA',
  'CONTADOR',
  'DENUNCIADA',
  'DENUNCIADO',
  'DENUNCIANTE',
  'DIRECTOR',
  'DIRECTORA',
  'DOCTOR',
  'DOCTORA',
  'FISCAL',
  'GERENTE',
  'INGENIERO',
  'JUEZ',
  'JUEZA',
  'MAGISTRADA',
  'MAGISTRADO',
  'MINISTRA',
  'MINISTRO',
  'NOTARIO',
  'PRESIDENTA',
  'PRESIDENTE',
  'REPRESENTANTE',
  'SECRETARIA',
  'SECRETARIO',
  'VOCAL',
  'VOCALES',
]);

/** Leading run of capitalized words (lowercase particles allowed between), as a substring. */
function capitalizedPrefix(value: string): string {
  const tokenPattern = /[^ \t]+/gu;
  let end = 0;
  let pendingParticle = false;
  let match: RegExpExecArray | null;

  while ((match = tokenPattern.exec(value)) !== null) {
    const token = match[0];

    if (startsUppercaseOrDigit(token)) {
      end = match.index + token.length;
      pendingParticle = false;
    } else if (!pendingParticle && isNameParticle(token.toUpperCase())) {
      pendingParticle = true;
    } else {
      break;
    }
  }

  return value.slice(0, end);
}

function isLikelyHonorificName(value: string): boolean {
  if (/\d/u.test(value) || !hasProperNameCapitalization(value)) {
    return false;
  }

  const tokens = normalizeForRules(value).split(/\s+/u).filter(Boolean);

  if (tokens.length === 0 || (tokens[0]?.length ?? 0) < 2) {
    return false;
  }

  if (tokens.some((token) => TITLE_WORDS.has(token))) {
    return false;
  }

  return tokens.length === 1 ? true : isLikelyPersonName(value);
}

const NAME_TOKEN = "[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑáéíóúüñ'-]+";
const NAME_PATTERN = `${NAME_TOKEN}(?:(?:[ \\t\\r\\n]+(?:de|del|la|las|los|van|von))*[ \\t\\r\\n]+${NAME_TOKEN}){1,4}`;
const NAME_LIST_SEPARATOR = '[ \\t\\r\\n]*(?:,[ \\t\\r\\n]*(?:y[ \\t\\r\\n]+)?|y[ \\t\\r\\n]+)';

/**
 * "Con la intervencion de los senores vocales Hernando Montoya Alberti, Camilo Nicanor
 * Carrillo Gomez, ... y Gianmarco Paz Mendoza." A list of full names after a plural title,
 * separated by commas and "y", may wrap across lines.
 */
function detectNameLists(text: string, options: DetectionEngineOptions): DetectionResult[] {
  if (!isEntityEnabled('person_name', options)) {
    return [];
  }

  const replacement = effectiveReplacement('person_name', 'redact', options);
  const trigger =
    /\b(?:se[ñn]ores\s+(?:vocales|magistrados|jueces|miembros|integrantes)|vocales|magistrados|jueces)[:\s]+/giu;
  const found: DetectionResult[] = [];
  let triggerMatch: RegExpExecArray | null;

  while ((triggerMatch = trigger.exec(text)) !== null) {
    let position = triggerMatch.index + triggerMatch[0].length;

    for (let count = 0; count < 12; count += 1) {
      const namePattern = new RegExp(NAME_PATTERN, 'uy');

      namePattern.lastIndex = position;

      const nameMatch = namePattern.exec(text);

      if (!nameMatch || !isLikelyPersonName(nameMatch[0])) {
        break;
      }

      const rawValue = nameMatch[0];
      const startOffset = nameMatch.index;
      const endOffset = startOffset + rawValue.length;
      const contextWindow = text.slice(Math.max(0, startOffset - 24), endOffset + 24);

      found.push({
        category: 'personal_data',
        confidence: 0.82,
        contextWindowHash: hashValue(contextWindow, options.hashSecret),
        endOffset,
        entityType: 'person_name',
        previewMasked: maskPreview(rawValue, replacement, 'person_name'),
        rawValueHash: hashValue(canonicalNameForHash(rawValue), options.hashSecret),
        replacementType: replacement,
        ruleId: 'name-list-after-title-v1',
        startOffset,
      });

      const separator = new RegExp(NAME_LIST_SEPARATOR, 'uy');

      separator.lastIndex = endOffset;

      const separatorMatch = separator.exec(text);

      if (!separatorMatch) {
        break;
      }

      position = endOffset + separatorMatch[0].length;
    }
  }

  return found;
}

function startsUppercaseOrDigit(token: string): boolean {
  const first = [...token][0] ?? '';

  return /\d/u.test(first) || (first !== first.toLowerCase() && first === first.toUpperCase());
}

/**
 * Names and organization names are written with capitals. The case-insensitive context
 * rules otherwise accept ordinary lowercase words ("denunciante podra comunicarlo").
 * Lowercase particles inside a name ("de", "del", "la") are fine.
 */
function hasProperNameCapitalization(value: string): boolean {
  const tokens = value.split(/[\s,]+/u).filter((token) => token.length > 0);

  return (
    tokens.length > 0 &&
    startsUppercaseOrDigit(tokens[0] ?? '') &&
    tokens.every(
      (token) =>
        startsUppercaseOrDigit(token) ||
        /^[&.'-]/u.test(token) ||
        isNameParticle(token.toUpperCase()),
    )
  );
}

/** Same person, same hash: ignore case, accents and spacing. */
function canonicalNameForHash(value: string): string {
  return foldForMatching(value)
    .replace(/[\s,]+/gu, ' ')
    .trim();
}

function foldForMatching(value: string): string {
  let folded = '';

  for (const character of value) {
    const index = FOLD_FROM.indexOf(character);

    folded += index === -1 ? character.toLowerCase() : FOLD_TO[index]!.toLowerCase();
  }

  return folded;
}

/**
 * Once a full name is known, the same person is usually mentioned again in shorter forms:
 * "Maria Elena" or "Torres Vega" (any run of 2+ consecutive name tokens) and "el senor
 * Castillo" (a single surname introduced by an honorific). Searching for those forms closes
 * the most common recall gap of context-only name detection.
 */
function detectNameCoreferences(
  text: string,
  known: readonly DetectionResult[],
  options: DetectionEngineOptions,
): DetectionResult[] {
  if (!isEntityEnabled('person_name', options)) {
    return [];
  }

  const names = known.filter(
    (detection) =>
      detection.entityType === 'person_name' &&
      hasProperNameCapitalization(text.slice(detection.startOffset, detection.endOffset)),
  );

  if (names.length === 0) {
    return [];
  }

  const foldedText = foldForMatching(text);
  const nameReplacement = effectiveReplacement('person_name', 'redact', options);
  const found: DetectionResult[] = [];
  const claimed = new Set<string>();

  for (const name of names) {
    const tokens = foldForMatching(text.slice(name.startOffset, name.endOffset))
      .split(/[\s,]+/u)
      .filter((token) => token.length > 0);
    const wordTokens = tokens.filter((token) => !isNameParticle(token.toUpperCase()));
    const variants = new Set<string>();

    for (let from = 0; from < tokens.length; from += 1) {
      for (let to = from + 2; to <= tokens.length; to += 1) {
        const run = tokens.slice(from, to);
        const edges = [run[0], run[run.length - 1]];

        // A run must start and end on a real word, never on "de", "la", ...
        if (edges.every((token) => token && !isNameParticle(token.toUpperCase()))) {
          variants.add(run.join(' '));
        }
      }
    }

    const surnames = new Set(wordTokens.filter((token) => token.length >= 4).slice(-2));

    for (const variant of variants) {
      collectVariantMatches({
        canonicalHash: name.rawValueHash,
        claimed,
        foldedText,
        found,
        known,
        nameReplacement,
        options,
        requireHonorific: false,
        text,
        variant,
      });
    }

    for (const surname of surnames) {
      collectVariantMatches({
        canonicalHash: name.rawValueHash,
        claimed,
        foldedText,
        found,
        known,
        nameReplacement,
        options,
        requireHonorific: true,
        text,
        variant: surname,
      });
    }
  }

  return found;
}

function collectVariantMatches(input: {
  canonicalHash: string;
  claimed: Set<string>;
  foldedText: string;
  found: DetectionResult[];
  known: readonly DetectionResult[];
  nameReplacement: ReplacementType;
  options: DetectionEngineOptions;
  requireHonorific: boolean;
  text: string;
  variant: string;
}): void {
  const pattern = new RegExp(
    `(?<![a-z0-9])${input.variant.split(' ').map(escapeRegex).join('[ \t\r\n,]+')}(?![a-z0-9])`,
    'gu',
  );
  let match: RegExpExecArray | null;

  while ((match = pattern.exec(input.foldedText)) !== null) {
    const startOffset = match.index;
    const endOffset = startOffset + match[0].length;
    const key = `${startOffset}:${endOffset}`;

    if (
      input.claimed.has(key) ||
      input.known.some(
        (detection) => detection.startOffset < endOffset && startOffset < detection.endOffset,
      )
    ) {
      continue;
    }

    if (
      input.requireHonorific &&
      !HONORIFIC_BEFORE_SURNAME.test(
        foldForMatching(input.text.slice(Math.max(0, startOffset - 16), startOffset)),
      )
    ) {
      continue;
    }

    // Only capitalized occurrences are names: never "otro lado" because a name once ended in it.
    if (!hasProperNameCapitalization(input.text.slice(startOffset, endOffset))) {
      continue;
    }

    input.claimed.add(key);

    const rawValue = input.text.slice(startOffset, endOffset);
    const contextWindow = input.text.slice(Math.max(0, startOffset - 24), endOffset + 24);

    input.found.push({
      category: 'personal_data',
      confidence: 0.78,
      contextWindowHash: hashValue(contextWindow, input.options.hashSecret),
      endOffset,
      entityType: 'person_name',
      previewMasked: maskPreview(rawValue, input.nameReplacement, 'person_name'),
      // Same hash as the full name: the same person gets the same pseudonym everywhere.
      rawValueHash: input.canonicalHash,
      replacementType: input.nameReplacement,
      ruleId: 'name-coreference-v1',
      startOffset,
    });
  }
}

function detectStandalonePersonNames(
  text: string,
  options: DetectionEngineOptions,
): DetectionResult[] {
  const detections: DetectionResult[] = [];

  if (!isEntityEnabled('person_name', options)) {
    return detections;
  }

  const nameReplacement = effectiveReplacement('person_name', 'redact', options);
  const standaloneNamePattern =
    /\b([A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+(?:[ \t]+(?:da|de|del|di|dos|la|las|los|van|von)?[ \t]*[A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑa-záéíóúüñ'-]+){1,5})\b/gu;
  let match: RegExpExecArray | null;

  while ((match = standaloneNamePattern.exec(text)) !== null) {
    const matchedName = trimNameTail(match[1] ?? match[0]);
    const rawValue = matchedName.replace(/\s+/gu, ' ').trim();
    const offsets = resolveOffsets(match, matchedName);

    if (
      !isLikelyPersonName(rawValue) ||
      isNonPersonalCoverField(text, offsets.startOffset) ||
      lineHasPeruLegalEntitySuffix(text, offsets.startOffset) ||
      isFollowedByPeruLegalEntitySuffix(text, offsets.endOffset) ||
      (!hasPersonNameSignal(rawValue) && !isOwnLine(text, offsets.startOffset, offsets.endOffset))
    ) {
      continue;
    }

    const contextWindow = text.slice(Math.max(0, offsets.startOffset - 24), offsets.endOffset + 24);

    detections.push({
      category: 'personal_data',
      confidence: 0.72,
      contextWindowHash: hashValue(contextWindow, options.hashSecret),
      endOffset: offsets.endOffset,
      entityType: 'person_name',
      previewMasked: maskPreview(rawValue, nameReplacement, 'person_name'),
      rawValueHash: hashValue(canonicalNameForHash(rawValue), options.hashSecret),
      replacementType: nameReplacement,
      ruleId: 'standalone-person-name-v1',
      startOffset: offsets.startOffset,
    });
  }

  return detections;
}

function resolveOffsets(
  match: RegExpExecArray,
  rawValue: string,
): { endOffset: number; startOffset: number } {
  const matchedText = match[0];
  const relativeOffset = matchedText.indexOf(rawValue);

  if (relativeOffset === -1) {
    return {
      endOffset: match.index + matchedText.length,
      startOffset: match.index,
    };
  }

  const startOffset = match.index + relativeOffset;

  return {
    endOffset: startOffset + rawValue.length,
    startOffset,
  };
}

function resolveOverlaps(detections: DetectionResult[]): DetectionResult[] {
  const sorted = [...detections].sort((left, right) => {
    if (left.startOffset !== right.startOffset) {
      return left.startOffset - right.startOffset;
    }

    return protectionScore(right) - protectionScore(left);
  });
  const accepted: DetectionResult[] = [];

  for (const detection of sorted) {
    const overlapIndex = accepted.findIndex((candidate) => overlaps(candidate, detection));

    if (overlapIndex === -1) {
      accepted.push(detection);
      continue;
    }

    const existing = accepted[overlapIndex];

    // On equal protection keep the wider detection: it leaves less of the value visible.
    if (
      existing &&
      (protectionScore(detection) > protectionScore(existing) ||
        (protectionScore(detection) === protectionScore(existing) &&
          detection.endOffset - detection.startOffset > existing.endOffset - existing.startOffset))
    ) {
      accepted[overlapIndex] = detection;
    }
  }

  return accepted.sort((left, right) => left.startOffset - right.startOffset);
}

function overlaps(left: DetectionResult, right: DetectionResult): boolean {
  return left.startOffset < right.endOffset && right.startOffset < left.endOffset;
}

function protectionScore(detection: DetectionResult): number {
  const categoryScore: Record<EntityCategory, number> = {
    confidential_data: 4,
    identifier: 3,
    personal_data: 1,
    sensitive_data: 5,
  };
  const replacementScore: Record<ReplacementType, number> = {
    mask: 1,
    pseudonymize: 2,
    redact: 4,
    remove: 3,
  };

  return categoryScore[detection.category] * 10 + replacementScore[detection.replacementType];
}

function calculateRiskLevel(detections: readonly DetectionResult[]): RiskLevel {
  if (detections.some((detection) => detection.category === 'sensitive_data')) {
    return 'critical';
  }

  if (detections.some((detection) => detection.entityType === 'credit_card')) {
    return 'high';
  }

  if (detections.length >= 5) {
    return 'high';
  }

  if (detections.length > 0) {
    return 'medium';
  }

  return 'low';
}

function maskPreview(
  value: string,
  replacementType: ReplacementType,
  entityType: EntityType,
): string {
  if (replacementType === 'redact') {
    return `[${entityType.toUpperCase()} REDACTADO]`;
  }

  if (replacementType === 'pseudonymize') {
    return `${entityType.toUpperCase()}_001`;
  }

  const visibleSuffix = value.replace(/\s/gu, '').slice(-4);

  return `${'*'.repeat(Math.max(4, Math.min(8, value.length - visibleSuffix.length)))}${visibleSuffix}`;
}

function hashValue(value: string, secret: string | undefined): string {
  if (secret) {
    return `hmac-sha256:${createHmac('sha256', secret).update(value).digest('hex')}`;
  }

  return `sha256:${createHash('sha256').update(value).digest('hex')}`;
}

function cloneGlobalRegex(pattern: RegExp): RegExp {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;

  return new RegExp(pattern.source, flags);
}

function dictionaryRule(
  entityType: EntityType,
  category: EntityCategory,
  replacementType: ReplacementType,
  ruleId: string,
  terms: readonly string[],
): DetectorRule {
  return {
    category,
    confidence: 0.74,
    entityType,
    pattern: new RegExp(`\\b(?:${terms.map(escapeRegex).join('|')})\\b`, 'giu'),
    replacementType,
    ruleId,
  };
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

function isLikelyPhoneNumber(value: string): boolean {
  const digits = value.replace(/\D/gu, '');

  return digits.length >= 6 && digits.length <= 11;
}

function isLikelyPeruDni(value: string, match?: RegExpExecArray, text?: string): boolean {
  const digits = value.replace(/\D/gu, '');

  if (!/^\d{8}$/u.test(digits) || /^(\d)\1{7}$/u.test(digits)) {
    return false;
  }

  const numeric = Number(digits);

  if (numeric < 1000000) {
    return false;
  }

  if (match && text) {
    const leftContext = text.slice(Math.max(0, match.index - 24), match.index).toLowerCase();

    if (/\b(?:expediente|resoluci[oó]n|caso|ruc|cuenta|cci|partida)\b/u.test(leftContext)) {
      return false;
    }
  }

  return true;
}

function isLikelyPeruRuc(value: string): boolean {
  const digits = value.replace(/\D/gu, '');

  if (!/^(?:10|20)\d{9}$/u.test(digits) || /^(\d)\1{10}$/u.test(digits)) {
    return false;
  }

  const factors = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
  const sum = factors.reduce((total, factor, index) => total + Number(digits[index]) * factor, 0);
  const remainder = 11 - (sum % 11);
  const checkDigit = remainder === 10 ? 0 : remainder === 11 ? 1 : remainder;

  return checkDigit === Number(digits[10]);
}

function isLikelyBankAccount(value: string): boolean {
  const digits = value.replace(/\D/gu, '');

  return digits.length >= 10 && digits.length <= 20 && !/^(\d)\1+$/u.test(digits);
}

function isLikelyPersonName(value: string): boolean {
  if (/\d/u.test(value) || !hasProperNameCapitalization(value)) {
    return false;
  }

  const normalized = normalizeForRules(value);
  const disallowedNameTokens = [
    'ADMINISTRATIVA',
    'ADMINISTRATIVO',
    'CELERIDAD',
    'CIVIL',
    'CODIGO',
    'COMISION',
    'COMPETENCIA',
    'DECRETO',
    'DEFENSA',
    'DERECHO',
    'EFICACIA',
    'ESPECIALIZADA',
    'INSTITUTO',
    'INTELECTUAL',
    'JUDICIAL',
    'JUSTICIA',
    'LEY',
    'NACIONAL',
    'ORDENAMIENTO',
    'PRELIMINAR',
    'PRINCIPIO',
    'PROCESAL',
    'PROPIEDAD',
    'SUPERINTENDENCIA',
    'SUPREMO',
    'TRIBUNAL',
    'ANEXO',
    'ANTECEDENTES',
    'AREA',
    'ARTICULO',
    'ATENCION',
    'BASE',
    'CAPITULO',
    'COMPLEMENTARIAS',
    'CONCLUSIONES',
    'CONSIDERANDO',
    'CUARTO',
    'DEFINICIONES',
    'DEROGATORIAS',
    'DISPOSICION',
    'DISPOSICIONES',
    'FINALES',
    'FINALIDAD',
    'FUNDAMENTOS',
    'GENERALES',
    'OBJETO',
    'PRIMERA',
    'PRIMERO',
    'QUINTO',
    'RESUELVE',
    'SECCION',
    'SEGUNDA',
    'SEGUNDO',
    'TERCERA',
    'TERCERO',
    'TITULO',
    'TRANSITORIAS',
    'VISTOS',
    'CATEGORIAS',
    'CITA',
    'COMUNICACION',
    'CONSUMIDOR',
    'CONTINUA',
    'CORRECTIVAS',
    'COSTAS',
    'COSTOS',
    'DEBER',
    'DOCUMENTO',
    'EDUCACION',
    'EJECUTIVA',
    'EXPEDIENTE',
    'FACULTAD',
    'FORMATO',
    'GRADUACION',
    'IDONEIDAD',
    'INFORMACION',
    'INTERMEDIACION',
    'MATERIAS',
    'MEDIDAS',
    'MONETARIA',
    'OTROS',
    'PARTE',
    'PROCEDENCIA',
    'PROCEDIMIENTO',
    'PROTECCION',
    'RESOLUCION',
    'REVISION',
    'SANCION',
    'SENTENCIA',
    'SEDE',
    'TIPOS',
    'UNIDAD',
    'VISTA',
  ];
  if (hasCorporateOrInstitutionalMarker(normalized)) {
    return false;
  }

  const tokens = normalized.split(/\s+/u).filter(Boolean);
  const meaningfulTokens = tokens.filter((token) => !isNameParticle(token));

  if (meaningfulTokens.some((token) => disallowedNameTokens.includes(token))) {
    return false;
  }

  const particles = new Set([
    'DA',
    'DE',
    'DEL',
    'DI',
    'DOS',
    'LA',
    'LAS',
    'LOS',
    'VAN',
    'VON',
    'Y',
  ]);

  return (
    tokens.length >= 2 &&
    tokens.length <= 6 &&
    meaningfulTokens.length >= 2 &&
    tokens.every((token) => token.length >= 2 || particles.has(token))
  );
}

function hasPersonNameSignal(value: string): boolean {
  const originalTokens = value.split(/\s+/u).filter((token) => token.length > 0);
  const normalizedTokens = normalizeForRules(value)
    .split(/\s+/u)
    .filter((token) => token.length > 0 && !isNameParticle(token));

  if (normalizedTokens.length < 2) {
    return false;
  }

  if (
    originalTokens
      .filter((token) => !isNameParticle(normalizeForRules(token)))
      .every((token) => token === token.toUpperCase() && /\p{L}/u.test(token) && token.length > 2)
  ) {
    return true;
  }

  return normalizedTokens.some((token) => commonGivenNames.has(token));
}

function isOwnLine(text: string, startOffset: number, endOffset: number): boolean {
  const lineStart = Math.max(text.lastIndexOf('\n', startOffset - 1) + 1, 0);
  const nextLineBreak = text.indexOf('\n', endOffset);
  const lineEnd = nextLineBreak === -1 ? text.length : nextLineBreak;

  return (
    text.slice(lineStart, startOffset).trim().length === 0 &&
    text.slice(endOffset, lineEnd).trim().length === 0
  );
}

function isNameParticle(token: string): boolean {
  return ['DA', 'DE', 'DEL', 'DI', 'DOS', 'LA', 'LAS', 'LOS', 'VAN', 'VON', 'Y'].includes(token);
}

const commonGivenNames = new Set([
  'ADRIANA',
  'ALEJANDRA',
  'ALEJANDRO',
  'ANA',
  'ANDREA',
  'ANDRES',
  'ANGELA',
  'ANTONIO',
  'BEATRIZ',
  'CARLA',
  'CARLOS',
  'CARMEN',
  'CLAUDIA',
  'DANIEL',
  'DIANA',
  'DIEGO',
  'EDUARDO',
  'ELENA',
  'FERNANDO',
  'FRANCISCO',
  'GABRIELA',
  'JORGE',
  'JOSE',
  'JUAN',
  'JULIO',
  'LAURA',
  'LUIS',
  'LUISA',
  'MARIA',
  'MARIO',
  'MARTIN',
  'MIGUEL',
  'MONICA',
  'PATRICIA',
  'PEDRO',
  'RAFAEL',
  'RICARDO',
  'RITA',
  'ROBERTO',
  'ROSA',
  'SANDRA',
  'SOFIA',
  'TERESA',
  'VALERIA',
  'VICTOR',
]);

function hasCorporateOrInstitutionalMarker(normalized: string): boolean {
  return (
    /\b(?:ASOCIACION|BANCO|COMISION|EMPRESA|EIRL|FINANCIERA|INDECOPI|INSTITUTO|MUNICIPALIDAD|TRIBUNAL|UNIVERSIDAD)\b/u.test(
      normalized,
    ) || hasPeruLegalEntitySuffix(normalized)
  );
}

function isNonPersonalCoverFieldMatch(match?: RegExpExecArray, text?: string): boolean {
  if (!match || !text) {
    return false;
  }

  return isNonPersonalCoverField(text, match.index);
}

function isNonPersonalCoverField(text: string, startOffset: number): boolean {
  const lineStart = Math.max(text.lastIndexOf('\n', startOffset - 1) + 1, 0);
  const lineEndIndex = text.indexOf('\n', startOffset);
  const lineEnd = lineEndIndex === -1 ? text.length : lineEndIndex;
  const linePrefix = normalizeForRules(text.slice(lineStart, startOffset));
  const fullLine = normalizeForRules(text.slice(lineStart, lineEnd));
  const nonPersonalLabels = ['ACTIVIDAD', 'MATERIA', 'MATERIAS', 'PROCEDENCIA', 'PROCEDIMIENTO'];

  if (nonPersonalLabels.some((label) => linePrefix === label || linePrefix.endsWith(label))) {
    return true;
  }

  return nonPersonalLabels.some((label) => fullLine.startsWith(`${label} `));
}

function isFollowedByPeruLegalEntitySuffixMatch(match?: RegExpExecArray, text?: string): boolean {
  if (!match || !text) {
    return false;
  }

  const rawValue = match[1] ?? match[0];
  const offsets = resolveOffsets(match, rawValue);

  return isFollowedByPeruLegalEntitySuffix(text, offsets.endOffset);
}

function isFollowedByPeruLegalEntitySuffix(text: string, endOffset: number): boolean {
  const rightContext = normalizeForRules(text.slice(endOffset, endOffset + 24));

  return /^(?:S A A|SAA|S A C|SAC|S A|SA|S R L|SRL|EIRL|E I R L)\b/u.test(rightContext);
}

function isPublicInstitutionalContactMatch(match?: RegExpExecArray, text?: string): boolean {
  if (!match || !text) {
    return false;
  }

  const window = institutionalLineWindow(text, match.index);
  const normalized = normalizeForRules(window);

  return (
    normalized.includes('INDECOPI') ||
    normalized.includes('INSTITUTO NACIONAL DE DEFENSA DE LA COMPETENCIA') ||
    /\b[A-Z0-9.-]+ GOB PE\b/u.test(normalized)
  );
}

function institutionalLineWindow(text: string, offset: number): string {
  let start = Math.max(text.lastIndexOf('\n', offset - 1) + 1, 0);

  for (let index = 0; index < 2 && start > 0; index += 1) {
    start = Math.max(text.lastIndexOf('\n', start - 2) + 1, 0);
  }

  let end = text.indexOf('\n', offset);
  end = end === -1 ? text.length : end;

  for (let index = 0; index < 2 && end < text.length; index += 1) {
    const next = text.indexOf('\n', end + 1);
    end = next === -1 ? text.length : next;
  }

  return text.slice(start, end);
}

function lineHasPeruLegalEntitySuffixMatch(match?: RegExpExecArray, text?: string): boolean {
  if (!match || !text) {
    return false;
  }

  return lineHasPeruLegalEntitySuffix(text, match.index);
}

function lineHasPeruLegalEntitySuffix(text: string, offset: number): boolean {
  const lineStart = Math.max(text.lastIndexOf('\n', offset - 1) + 1, 0);
  const lineEndIndex = text.indexOf('\n', offset);
  const lineEnd = lineEndIndex === -1 ? text.length : lineEndIndex;

  return hasPeruLegalEntitySuffix(normalizeForRules(text.slice(lineStart, lineEnd)));
}

function isLikelyOrganization(value: string): boolean {
  if (!hasProperNameCapitalization(value)) {
    return false;
  }

  const normalized = normalizeForRules(value);

  if (hasPeruLegalEntitySuffix(normalized)) {
    return false;
  }

  if (
    isLikelyPersonName(value) &&
    !/\b(?:SAA|SAC|SA|SRL|EIRL|BANCO|ASOCIACION|EMPRESA)\b/u.test(normalized)
  ) {
    return false;
  }

  const organizationMarkers = [
    'ASOCIACION',
    'BANCO',
    'CLINICA',
    'COMISION',
    'EIRL',
    'EMPRESA',
    'FINANCIERA',
    'FUNDACION',
    'INSTITUTO',
    'MUNICIPALIDAD',
    'S A',
    'S A A',
    'SA',
    'SAA',
    'SAC',
    'S R L',
    'SRL',
    'UNIVERSIDAD',
  ];

  return (
    normalized.split(/\s+/u).filter(Boolean).length >= 2 &&
    organizationMarkers.some((marker) => normalized.includes(marker))
  );
}

function hasPeruLegalEntitySuffix(normalized: string): boolean {
  return /\b(?:S\s*A\s*A|SAA|S\s*A\s*C|SAC|S\s*A|SA|S\s*R\s*L|SRL|EIRL|E\s*I\s*R\s*L)\b/u.test(
    normalized,
  );
}

function titleCaseName(value: string): string {
  return value
    .toLowerCase()
    .replace(/\b[\p{L}'-]+/gu, (token) => token.charAt(0).toUpperCase() + token.slice(1));
}

function normalizeForRules(value: string): string {
  return value
    .normalize('NFD')
    .replace(/\p{Diacritic}/gu, '')
    .replace(/[^A-Z0-9\s]/giu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
    .toUpperCase();
}

function isLikelyCreditCard(value: string): boolean {
  if (!/^\d{13,19}$/u.test(value)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;

  for (let index = value.length - 1; index >= 0; index -= 1) {
    let digit = Number(value[index]);

    if (shouldDouble) {
      digit *= 2;

      if (digit > 9) {
        digit -= 9;
      }
    }

    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}
