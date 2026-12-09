import { describe, expect, it } from 'vitest';
import {
  ANONYMIZATION_PROFILES,
  ENTITY_GROUPS,
  ENTITY_TYPES,
  resolveAnonymizationConfig,
} from '../config/index.js';
import { detectSensitiveEntities } from '../detectors/index.js';
import { anonymizeText } from '../anonymizers/index.js';

const SAMPLE =
  'Denunciante: Maria Elena Torres Vega DNI 12345678. Correo persona@example.com. Telefono 987654321. Historia clinica reservada.';

describe('anonymization config', () => {
  it('assigns every entity type to exactly one group', () => {
    const assigned = ENTITY_GROUPS.flatMap((group) => [...group.entityTypes]);

    expect([...assigned].sort()).toEqual([...ENTITY_TYPES].sort());
    expect(new Set(assigned).size).toBe(assigned.length);
  });

  it('enables everything by default', () => {
    const result = resolveAnonymizationConfig(undefined);

    expect(result.ok && result.config.enabledEntityTypes).toEqual([...ENTITY_TYPES]);
  });

  it('resolves profiles, categories and explicit types with the documented precedence', () => {
    const profile = resolveAnonymizationConfig({ profile: 'direct_identifiers' });
    const categories = resolveAnonymizationConfig({
      categories: ['contact'],
      profile: 'maximum',
    });
    const explicit = resolveAnonymizationConfig({
      categories: ['contact'],
      enabledEntityTypes: ['dni'],
    });

    expect(profile.ok && profile.config.enabledEntityTypes).not.toContain('organization');
    expect(categories.ok && categories.config.enabledEntityTypes).toEqual(
      ['email', 'phone', 'address', 'ip_address', 'url', 'location_data'].sort(
        (a, b) => ENTITY_TYPES.indexOf(a as never) - ENTITY_TYPES.indexOf(b as never),
      ),
    );
    expect(categories.ok && categories.config.maskingPolicy).toBe('strict');
    expect(explicit.ok && explicit.config.enabledEntityTypes).toEqual(['dni']);
    expect(ANONYMIZATION_PROFILES.map((item) => item.id)).toContain('maximum');
  });

  it.each([
    'text',
    [],
    { profile: 'nope' },
    { categories: ['nope'] },
    { categories: 'contact' },
    { enabledEntityTypes: ['dni', 'nope'] },
    { enabledEntityTypes: [] },
    { maskingPolicy: 'loose' },
    { replacementOverrides: { dni: 'delete' } },
    { replacementOverrides: { nope: 'mask' } },
  ])('rejects invalid input %j', (input) => {
    expect(resolveAnonymizationConfig(input).ok).toBe(false);
  });
});

describe('detection with enabled types', () => {
  it('skips disabled types and reports them in the summary', () => {
    const result = detectSensitiveEntities(SAMPLE, { enabledEntityTypes: ['email', 'phone'] });
    const types = result.detections.map((detection) => detection.entityType);

    expect(types).toEqual(['email', 'phone']);
    expect(result.summary.disabledEntityTypes).toContain('person_name');
    expect(result.summary.disabledEntityTypes).toContain('dni');
    expect(result.summary.disabledEntityTypes).not.toContain('email');
  });

  it('detects the same entities as before when everything is enabled', () => {
    const all = detectSensitiveEntities(SAMPLE);
    const explicit = detectSensitiveEntities(SAMPLE, { enabledEntityTypes: ENTITY_TYPES });

    expect(explicit.detections).toEqual(all.detections);
    expect(explicit.summary.disabledEntityTypes).toBeUndefined();
  });

  it('does not let a disabled type swallow an overlapping enabled one', () => {
    const text = 'Correo: persona@example.com';
    const onlyUrl = detectSensitiveEntities(text, { enabledEntityTypes: ['email'] });

    expect(onlyUrl.detections.map((detection) => detection.entityType)).toEqual(['email']);
  });

  it('applies replacement overrides to rules and name detectors', () => {
    const result = detectSensitiveEntities(SAMPLE, {
      replacementOverrides: { email: 'redact', person_name: 'pseudonymize' },
    });
    const email = result.detections.find((detection) => detection.entityType === 'email');
    const name = result.detections.find((detection) => detection.entityType === 'person_name');

    expect(email?.replacementType).toBe('redact');
    expect(email?.previewMasked).toBe('[EMAIL REDACTADO]');
    expect(name?.replacementType).toBe('pseudonymize');

    const anonymized = anonymizeText({ detections: result.detections, text: SAMPLE });

    expect(anonymized.anonymizedText).not.toContain('persona@example.com');
    expect(anonymized.anonymizedText).toContain('PERSON_NAME_');
  });
});

describe('name coreference', () => {
  it('finds multi-word partial mentions of a known full name', () => {
    const text =
      'Denunciante: Maria Elena Torres Vega. La senora Maria Elena declaro que Torres Vega llego tarde.';
    const found = detectSensitiveEntities(text).detections.map((detection) =>
      text.slice(detection.startOffset, detection.endOffset),
    );

    expect(found).toContain('Maria Elena');
    expect(found).toContain('Torres Vega');
  });

  it('does not flag a bare surname without an honorific', () => {
    const text = 'Denunciante: Luis Alberto Castillo Rivas. El castillo medieval fue restaurado.';
    const found = detectSensitiveEntities(text).detections.map((detection) =>
      text.slice(detection.startOffset, detection.endOffset),
    );

    expect(found).not.toContain('castillo');
  });
});

describe('pseudonym schemes', () => {
  const overrides = { replacementOverrides: { person_name: 'pseudonymize' as const } };
  const first = 'Denunciante: Maria Elena Torres Vega DNI 45678912.';
  const second = 'Demandante: Pedro Pablo Ramos Ibarra. Testigo: Maria Elena Torres Vega.';

  function pseudonymsFor(text: string, pseudonymScheme: 'sequential' | 'stable') {
    const { detections } = detectSensitiveEntities(text, { hashSecret: 'k', ...overrides });
    const { anonymizedText } = anonymizeText({
      detections,
      options: { pseudonymScheme },
      text,
    });

    return anonymizedText.match(/PERSON_NAME_[0-9A-F]+/gu) ?? [];
  }

  it('keeps the same person on the same pseudonym across documents when stable', () => {
    const inFirst = pseudonymsFor(first, 'stable');
    const inSecond = pseudonymsFor(second, 'stable');

    expect(inFirst).toHaveLength(1);
    expect(inSecond).toHaveLength(2);
    expect(inSecond).toContain(inFirst[0]);
    expect(new Set(inSecond).size).toBe(2);
  });

  it('numbers per document when sequential, so pseudonyms do not line up across documents', () => {
    expect(pseudonymsFor(first, 'sequential')).toEqual(['PERSON_NAME_001']);
    expect(pseudonymsFor(second, 'sequential')).toEqual(['PERSON_NAME_001', 'PERSON_NAME_002']);
  });
});

describe('lowercase words are never names', () => {
  function found(text: string): string[] {
    return detectSensitiveEntities(text).detections.map((detection) =>
      text.slice(detection.startOffset, detection.endOffset),
    );
  }

  it('does not take ordinary words after a party keyword for a name', () => {
    expect(
      found('la parte denunciante podra comunicarlo a la Comision, y el denunciado era inusual.'),
    ).toEqual([]);
  });

  it('does not let trailing lowercase words ride along with a real name', () => {
    expect(found('a favor del senor Javier Vidal Olcese en un plazo no mayor de 15 dias')).toEqual([
      'Javier Vidal Olcese',
    ]);
  });

  it('does not spread a name to the phrases it once swallowed', () => {
    const text = [
      'a favor del senor Javier Vidal Olcese en un plazo no mayor de 15 dias.',
      'El Banco, en un plazo de 15 dias, por otro lado, en su contra, por ejemplo.',
      'El senor Vidal declaro.',
    ].join('\n');
    const result = found(text);

    expect(result).toContain('Javier Vidal Olcese');
    expect(result).toContain('Vidal');
    expect(result).not.toContain('en un');
    expect(result).not.toContain('otro lado');
    expect(result).not.toContain('en su');
    expect(result).not.toContain('por ejemplo');
  });

  it('does not flag lowercase words after an organization keyword', () => {
    expect(found('la entidad financiera rechazo su pedido')).toEqual([]);
  });
});

describe('honorific surnames and name lists', () => {
  function found(text: string): string[] {
    return detectSensitiveEntities(text).detections.map((detection) =>
      text.slice(detection.startOffset, detection.endOffset),
    );
  }

  it('detects a lone surname after an honorific, with or without accents', () => {
    expect(found('presentado por el señor Oré el 1 de agosto de 2023')).toEqual(['Oré']);
    expect(found('indicar que el senor Ore narro en su denuncia')).toEqual(['Ore']);
  });

  it('does not take titles or lowercase words after an honorific for a name', () => {
    expect(
      found('El señor Presidente indicó; el señor juez resolvió; los señores vocales.'),
    ).toEqual([]);
  });

  it('detects every name of a list of vocales, even wrapped across lines', () => {
    const text =
      'Con la intervención de los señores vocales Hernando Montoya Alberti, Camilo\n' +
      'Nicanor Carrillo Gómez, Julio Baltazar Durand Carrión, Claudia Antoinette\n' +
      'Mansen Arrieta y Gianmarco Paz Mendoza.';
    const names = found(text).map((value) => value.replace(/\s+/gu, ' '));

    expect(names).toEqual([
      'Hernando Montoya Alberti',
      'Camilo Nicanor Carrillo Gómez',
      'Julio Baltazar Durand Carrión',
      'Claudia Antoinette Mansen Arrieta',
      'Gianmarco Paz Mendoza',
    ]);
  });

  it('does not treat a plain mention of vocales as a list of names', () => {
    expect(found('Los vocales de la Sala resolvieron. Los jueces Superiores deliberaron.')).toEqual(
      [],
    );
  });
});
