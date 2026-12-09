import { describe, expect, it } from 'vitest';
import { anonymizeText } from '../anonymizers/index.js';
import { detectSensitiveEntities } from '../detectors/index.js';
import type { DetectionResult } from '../types/index.js';

describe('detection result contract', () => {
  it('uses masked previews instead of raw values', () => {
    const result = {
      category: 'identifier',
      confidence: 0.95,
      endOffset: 18,
      entityType: 'dni',
      previewMasked: '****1234',
      rawValueHash: 'sha256:test',
      replacementType: 'mask',
      startOffset: 10,
    } satisfies DetectionResult;

    expect(Object.keys(result)).not.toContain('rawValue');
  });
});

describe('local anonymizer', () => {
  it('applies masked and redacted replacements without returning raw values', () => {
    const text =
      'DNI 12345678 y correo persona@example.com con URL https://example.com/caso y tarjeta 4111 1111 1111 1111.';
    const detectionResult = detectSensitiveEntities(text);
    const result = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(result.anonymizedText).toContain('****5678');
    expect(result.anonymizedText).toContain('********.com');
    expect(result.anonymizedText).toContain('[URL REDACTADO]');
    expect(result.anonymizedText).toContain('********1111');
    expect(result.anonymizedText).not.toContain('12345678');
    expect(result.anonymizedText).not.toContain('persona@example.com');
    expect(result.anonymizedText).not.toContain('https://example.com/caso');
    expect(result.anonymizedText).not.toContain('4111 1111 1111 1111');
    expect(JSON.stringify(result.replacements)).not.toContain('rawValue');
    expect(result.summary).toMatchObject({
      replacementsApplied: 4,
      rulesVersion: 'local-anonymizer-v1',
    });
  });

  it('keeps pseudonyms consistent for repeated raw hashes', () => {
    const text = 'Maria Lopez firmo. Maria Lopez reviso.';
    const detections: DetectionResult[] = [
      {
        category: 'personal_data',
        confidence: 0.9,
        endOffset: 11,
        entityType: 'person_name',
        previewMasked: 'PERSON_NAME_001',
        rawValueHash: 'sha256:maria-lopez',
        replacementType: 'pseudonymize',
        startOffset: 0,
      },
      {
        category: 'personal_data',
        confidence: 0.9,
        endOffset: 30,
        entityType: 'person_name',
        previewMasked: 'PERSON_NAME_001',
        rawValueHash: 'sha256:maria-lopez',
        replacementType: 'pseudonymize',
        startOffset: 19,
      },
    ];
    const result = anonymizeText({ detections, text });

    expect(result.anonymizedText).toBe('PERSON_NAME_001 firmo. PERSON_NAME_001 reviso.');
  });

  it('can use a strict masking policy that fully redacts masked values', () => {
    const text = 'DNI 12345678 y correo persona@example.com.';
    const detectionResult = detectSensitiveEntities(text);
    const result = anonymizeText({
      detections: detectionResult.detections,
      options: {
        maskingPolicy: 'strict',
      },
      text,
    });

    expect(result.anonymizedText).toContain('[DNI REDACTADO]');
    expect(result.anonymizedText).toContain('[EMAIL REDACTADO]');
    expect(result.anonymizedText).not.toContain('5678');
    expect(result.anonymizedText).not.toContain('.com');
  });
});

describe('local detectors', () => {
  it('detects DNI values without exposing raw values', () => {
    const result = detectSensitiveEntities('DNI 12345678 registrado.');
    const dni = result.detections.find((detection) => detection.entityType === 'dni');

    expect(dni).toMatchObject({
      previewMasked: '****5678',
      rawValueHash: expect.stringMatching(/^sha256:/u),
    });
    expect(JSON.stringify(dni)).not.toContain('12345678');
  });

  it('can hash detected values with an HMAC secret', () => {
    const result = detectSensitiveEntities('DNI 12345678 registrado.', {
      hashSecret: 'test-detection-secret',
    });
    const dni = result.detections.find((detection) => detection.entityType === 'dni');

    expect(dni).toMatchObject({
      contextWindowHash: expect.stringMatching(/^hmac-sha256:/u),
      rawValueHash: expect.stringMatching(/^hmac-sha256:/u),
    });
    expect(JSON.stringify(dni)).not.toContain('12345678');
  });

  it('detects natural person RUC values', () => {
    const result = detectSensitiveEntities('RUC 10000000006 activo.');

    expect(result.detections).toEqual([
      expect.objectContaining({
        entityType: 'ruc',
        previewMasked: '*******0006',
      }),
    ]);
  });

  it('detects email values', () => {
    const result = detectSensitiveEntities('Correo: persona@example.com');

    expect(result.detections).toEqual([
      expect.objectContaining({
        entityType: 'email',
        previewMasked: '********.com',
      }),
    ]);
  });

  it('detects mobile phone values', () => {
    const result = detectSensitiveEntities(
      'Telefono 987 654 321 y Telf.: 224 7800 / Fax: 224 0348',
    );

    expect(result.detections.map((detection) => detection.entityType)).toEqual([
      'phone',
      'phone',
      'phone',
    ]);
  });

  it('detects credit cards only when Luhn is valid', () => {
    const result = detectSensitiveEntities('Tarjeta 4111 1111 1111 1111 no debe verse.');

    expect(result.detections).toEqual([
      expect.objectContaining({
        entityType: 'credit_card',
        previewMasked: '********1111',
      }),
    ]);
  });

  it('detects IP addresses and URLs', () => {
    const result = detectSensitiveEntities('IP 192.168.1.10 y URL https://example.com/caso?id=1');

    expect(result.detections.map((detection) => detection.entityType)).toEqual([
      'ip_address',
      'url',
    ]);
  });

  it('detects passport and foreigner card values by context', () => {
    const result = detectSensitiveEntities('Pasaporte A1234567 y CE 123456789.');

    expect(result.detections.map((detection) => detection.entityType)).toEqual([
      'passport',
      'foreigner_card',
    ]);
  });

  it('detects bank accounts, license plates with vehicle context, and signatures', () => {
    const result = detectSensitiveEntities(
      'Cuenta 12345678901234567890, placa ABC-123. Firma: Maria Lopez',
    );

    expect(result.detections.map((detection) => detection.entityType)).toEqual([
      'bank_account',
      'license_plate',
      'signature',
    ]);
  });

  it('does not treat legal expediente codes as personal identifiers', () => {
    const result = detectSensitiveEntities('EXPEDIENTE N.º 014-2025/MPP-SIA');

    expect(result.detections.map((detection) => detection.entityType)).not.toContain('case_number');
    expect(result.detections.map((detection) => detection.entityType)).not.toContain(
      'license_plate',
    );
    expect(result.detections).toHaveLength(0);
  });

  it('does not anonymize expediente or resolution numbers', () => {
    const result = detectSensitiveEntities(
      'Expediente: 1234-2024/CCO. Resolución N.º 014-2025/MPP-SIA.',
    );

    expect(result.detections.map((detection) => detection.entityType)).not.toContain('case_number');
    expect(result.detections).toHaveLength(0);
  });

  it('does not anonymize legal entity names with Peruvian company suffixes', () => {
    const result = detectSensitiveEntities('Proveedor: Banco de Lima SAC con RUC 20100070970.');

    expect(result.detections).toHaveLength(0);
    expect(JSON.stringify(result.detections)).not.toContain('organization');
  });

  it('preserves S.A., S.A.A., S.A.C., SRL, and EIRL company names', () => {
    const result = detectSensitiveEntities(
      [
        'Razón social: Consultora Legal S.A.',
        'Denunciado: SCOTIABANK PERÚ S.A.A.',
        'Proveedor: Servicios Integrales S.A.C. con RUC 20100070970.',
        'Empresa: Soluciones Digitales SRL.',
        'Contratista: Archivo Seguro EIRL.',
      ].join('\n'),
    );

    expect(result.detections).toHaveLength(0);
  });

  it('detects address, location, and person name context', () => {
    const result = detectSensitiveEntities(
      'Nombre: Maria Lopez. Calle Los Sauces 123. Reside en Lima Norte.',
    );

    expect(result.detections.map((detection) => detection.entityType)).toEqual([
      'person_name',
      'address',
      'location_data',
    ]);
  });

  it('fully redacts legal person names with common party labels', () => {
    const text = 'DENUNCIANTE : JUAN PEDRO VAN HASSELT DÁVILA\nDNI 12345678';
    const detectionResult = detectSensitiveEntities(text);
    const anonymized = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(detectionResult.detections).toEqual([
      expect.objectContaining({
        entityType: 'person_name',
        previewMasked: '[PERSON_NAME REDACTADO]',
        replacementType: 'redact',
      }),
      expect.objectContaining({
        entityType: 'dni',
      }),
    ]);
    expect(anonymized.anonymizedText).toContain('[PERSON_NAME REDACTADO]');
    expect(anonymized.anonymizedText).not.toContain('JUAN');
    expect(anonymized.anonymizedText).not.toContain('HASSELT');
  });

  it('redacts judicial signature names in rulings', () => {
    const text =
      'Intimem-se e cumpra-se.\nSão Paulo, 12 de abril de 2022.\nMARIA LAURA TAVARES\nRelatora';
    const detectionResult = detectSensitiveEntities(text);
    const anonymized = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(detectionResult.detections).toEqual([
      expect.objectContaining({
        entityType: 'person_name',
        previewMasked: '[PERSON_NAME REDACTADO]',
        replacementType: 'redact',
        ruleId: 'legal-judicial-signature-name-v1',
      }),
    ]);
    expect(anonymized.anonymizedText).toContain('[PERSON_NAME REDACTADO]');
    expect(anonymized.anonymizedText).not.toContain('MARIA LAURA TAVARES');
  });

  it('redacts attributed speaker names followed by professional titles', () => {
    const text =
      'Cita 1\n\n“Lo resolvimos con la IA.”\n\nRita Carrillo\n\nCoordinadora Ejecutiva de Educación Continua de la Facultad de Educación';
    const detectionResult = detectSensitiveEntities(text);
    const anonymized = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(detectionResult.detections).toEqual([
      expect.objectContaining({
        entityType: 'person_name',
        previewMasked: '[PERSON_NAME REDACTADO]',
        replacementType: 'redact',
        ruleId: 'attribution-title-name-v1',
      }),
    ]);
    expect(anonymized.anonymizedText).toContain('[PERSON_NAME REDACTADO]');
    expect(anonymized.anonymizedText).not.toContain('Rita Carrillo');
  });

  it('redacts standalone person names without a role label', () => {
    const text = 'El documento menciona a Rita Carrillo y Carlos Perez como participantes.';
    const detectionResult = detectSensitiveEntities(text);
    const anonymized = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(detectionResult.detections).toEqual([
      expect.objectContaining({
        entityType: 'person_name',
        ruleId: 'standalone-person-name-v1',
      }),
      expect.objectContaining({
        entityType: 'person_name',
        ruleId: 'standalone-person-name-v1',
      }),
    ]);
    expect(anonymized.anonymizedText).not.toContain('Rita Carrillo');
    expect(anonymized.anonymizedText).not.toContain('Carlos Perez');
  });

  it('redacts less common person names when they appear on their own line', () => {
    const text = 'Participantes\n\nXimena Quispe\n\nTema tratado.';
    const detectionResult = detectSensitiveEntities(text);
    const anonymized = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(detectionResult.detections).toEqual([
      expect.objectContaining({
        entityType: 'person_name',
        ruleId: 'standalone-person-name-v1',
      }),
    ]);
    expect(anonymized.anonymizedText).not.toContain('Ximena Quispe');
  });

  it('does not treat institutional phrases as standalone person names', () => {
    const result = detectSensitiveEntities(
      'Facultad de Educacion Continua. Banco de Lima S.A.C. Expediente: 1234-2024/CCO.',
    );

    expect(result.detections).toHaveLength(0);
  });

  it('does not anonymize Indecopi cover metadata, matters, activities, or legal entities', () => {
    const result = detectSensitiveEntities(
      [
        'RESOLUCION 0440-2025/SPC-INDECOPI',
        'EXPEDIENTE 2032-2023/CC1',
        '',
        'PROCEDENCIA : COMISIÓN DE PROTECCIÓN AL CONSUMIDOR - SEDE LIMA SUR N° 1',
        'PROCEDIMIENTO : DE PARTE',
        'DENUNCIANTE : PERCY ANTONIO VALDIVIA BUSTAMANTE',
        'DENUNCIADO : BANCO DE CRÉDITO DEL PERÚ S.A.',
        'MATERIAS : DEBER DE IDONEIDAD',
        'GRADUACIÓN DE LA SANCIÓN',
        'MEDIDAS CORRECTIVAS',
        'COSTAS Y COSTOS',
        'ACTIVIDAD : OTROS TIPOS DE INTERMEDIACIÓN MONETARIA',
      ].join('\n'),
    );

    expect(result.detections).toEqual([
      expect.objectContaining({
        entityType: 'person_name',
      }),
    ]);
  });

  it('does not anonymize public entity institutional contact information', () => {
    const result = detectSensitiveEntities(
      [
        'INSTITUTO NACIONAL DE DEFENSA DE LA COMPETENCIA Y DE LA PROTECCION DE LA PROPIEDAD INTELECTUAL',
        'Calle de la Prosa 104, San Borja, Lima 41 - Peru / Fax: 224 0348',
        'E-mail: consultas@indecopi.gob.pe / Web: www.indecopi.gob.pe',
        'TRIBUNAL DE DEFENSA DE LA COMPETENCIA',
      ].join('\n'),
    );

    expect(result.detections).toHaveLength(0);
  });

  it('redacts person names in Indecopi cover metadata even when public entities are preserved', () => {
    const text = [
      'TRIBUNAL DE DEFENSA DE LA COMPETENCIA',
      'RESOLUCION 0544-2025/SPC-INDECOPI',
      'EXPEDIENTE 0088-2023/CPC-INDECOPI-CAJ',
      '',
      'PROCEDENCIA : COMISION DE LA OFICINA REGIONAL DEL INDECOPI DE CAJAMARCA',
      'PROCEDIMIENTO : DE PARTE',
      'DENUNCIANTE : CARLOS ALBERTO GOMEZ BAZAN',
      'DENUNCIADO : BANCO DE CREDITO DEL PERU S.A.',
      'MATERIA : IDONEIDAD DEL SERVICIO',
      'ACTIVIDAD : OTROS TIPOS DE INTERMEDIACION MONETARIA',
      '',
      'Mediante escrito del 5 de setiembre de 2023, el señor Carlos Alberto Gomez Bazan denuncio al Banco de Credito del Peru S.A.',
    ].join('\n');
    const detectionResult = detectSensitiveEntities(text);
    const anonymized = anonymizeText({
      detections: detectionResult.detections,
      text,
    });

    expect(detectionResult.detections).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          entityType: 'person_name',
        }),
      ]),
    );
    expect(anonymized.anonymizedText).not.toContain('CARLOS ALBERTO GOMEZ BAZAN');
    expect(anonymized.anonymizedText).not.toContain('Carlos Alberto Gomez Bazan');
    expect(anonymized.anonymizedText).toContain('BANCO DE CREDITO DEL PERU S.A.');
  });

  it('detects controlled dictionaries for sensitive data', () => {
    const result = detectSensitiveEntities(
      'Historia clinica con diagnostico de cancer y huella dactilar de menor de edad.',
    );

    expect(result.summary.riskLevel).toBe('critical');
    // The word "diagnostico" is not sensitive; the condition it introduces ("cancer") is.
    expect(result.detections.map((detection) => detection.entityType)).toEqual([
      'health_data',
      'health_data',
      'biometric_data',
      'minor_data',
    ]);
  });

  it('redacts the condition after a diagnosis, not just the keyword', () => {
    const text = 'Paciente con diagnostico de diabetes tipo 2 desde 2019.';
    const result = detectSensitiveEntities(text);
    const redacted = result.detections.map((detection) =>
      text.slice(detection.startOffset, detection.endOffset),
    );

    expect(redacted).toContain('diabetes tipo 2');
  });

  it('does not treat harmless legal wording as data of minors', () => {
    const result = detectSensitiveEntities(
      'Proceso de menor cuantia, pena menor a diez anos y el valor menor que el pactado.',
    );

    expect(result.detections).toEqual([]);
  });

  it('detects "el menor" as a minor reference', () => {
    const result = detectSensitiveEntities('Se escucho al menor en camara Gesell.');

    expect(result.detections.map((detection) => detection.entityType)).toEqual(['minor_data']);
  });

  it('resolves overlaps by keeping the more protective detection', () => {
    const result = detectSensitiveEntities('Cuenta 4111111111111111.');

    expect(result.detections).toEqual([
      expect.objectContaining({
        entityType: 'bank_account',
      }),
    ]);
  });
});
