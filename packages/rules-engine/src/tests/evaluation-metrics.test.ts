import { describe, expect, it } from 'vitest';
import { parseAnnotatedText } from '../eval/annotate.js';
import { buildReport, compareCase } from '../eval/metrics.js';
import { detectSensitiveEntities } from '../detectors/index.js';
import { evalCorpus } from './eval/corpus.js';

const THRESHOLDS = {
  byTypePrecision: {
    credit_card: 1,
    dni: 1,
    email: 1,
    health_data: 1,
    ip_address: 1,
    minor_data: 1,
    url: 1,
  },
  byTypeRecall: {
    health_data: 1,
    minor_data: 1,
    person_name: 1,
    phone: 1,
    address: 1,
    bank_account: 1,
    biometric_data: 1,
    credit_card: 1,
    dni: 1,
    email: 1,
    ip_address: 1,
    ruc: 1,
    url: 1,
  },
  overall: { f1: 0.97, precision: 0.95, recall: 0.99 },
};

function evaluate() {
  const outcomes = evalCorpus.map((entry) => {
    const { expected, text } = parseAnnotatedText(entry.text);
    const detections = detectSensitiveEntities(text, { hashSecret: 'eval' }).detections;

    return { entry, outcome: compareCase(expected, detections), text };
  });

  return { outcomes, report: buildReport(outcomes.map((item) => item.outcome)) };
}

describe('annotation parser', () => {
  it('strips markers and records exact offsets', () => {
    const parsed = parseAnnotatedText('DNI {{dni|12345678}} y {{email|a@b.pe}}.');

    expect(parsed.text).toBe('DNI 12345678 y a@b.pe.');
    expect(parsed.expected).toEqual([
      { endOffset: 12, entityType: 'dni', startOffset: 4 },
      { endOffset: 21, entityType: 'email', startOffset: 15 },
    ]);
  });
});

describe('detection quality on the synthetic corpus', () => {
  it('reports per-type precision and recall', () => {
    const { outcomes, report } = evaluate();

    if (process.env.EVAL_REPORT) {
      const rows = Object.entries(report.byType).map(([type, value]) => ({
        f1: value.f1.toFixed(2),
        fn: value.falseNegatives,
        fp: value.falsePositives,
        precision: value.precision.toFixed(2),
        recall: value.recall.toFixed(2),
        support: value.support,
        type,
      }));

      console.warn(JSON.stringify(rows, null, 1));
      console.warn(
        'overall',
        JSON.stringify({
          f1: report.overall.f1.toFixed(3),
          precision: report.overall.precision.toFixed(3),
          recall: report.overall.recall.toFixed(3),
        }),
      );

      for (const { entry, outcome, text } of outcomes) {
        for (const span of outcome.missed) {
          console.warn(
            `MISS  ${entry.id}: ${span.entityType} "${text.slice(span.startOffset, span.endOffset)}"`,
          );
        }

        for (const span of outcome.spurious) {
          console.warn(
            `EXTRA ${entry.id}: ${span.entityType} "${text.slice(span.startOffset, span.endOffset)}"`,
          );
        }
      }
    }

    expect(report.overall.support).toBeGreaterThan(30);
  });

  // Ratchet: these floors are the quality measured when the corpus was introduced. They may
  // only go up. Known gaps (listed with EVAL_REPORT=1) are what the thresholds leave room for.
  it('does not regress below the recorded quality floor', () => {
    const { report } = evaluate();

    expect(report.overall.recall).toBeGreaterThanOrEqual(THRESHOLDS.overall.recall);
    expect(report.overall.precision).toBeGreaterThanOrEqual(THRESHOLDS.overall.precision);
    expect(report.overall.f1).toBeGreaterThanOrEqual(THRESHOLDS.overall.f1);

    for (const [type, floor] of Object.entries(THRESHOLDS.byTypeRecall)) {
      const score = report.byType[type as keyof typeof report.byType];

      expect(score?.recall ?? 0, `recall of ${type}`).toBeGreaterThanOrEqual(floor);
    }

    for (const [type, floor] of Object.entries(THRESHOLDS.byTypePrecision)) {
      const score = report.byType[type as keyof typeof report.byType];

      expect(score?.precision ?? 0, `precision of ${type}`).toBeGreaterThanOrEqual(floor);
    }
  });

  it('never leaks a high-risk identifier that the corpus marks as expected', () => {
    const { outcomes } = evaluate();
    const critical = new Set(['dni', 'credit_card', 'bank_account', 'email', 'ruc', 'passport']);
    const leaked = outcomes.flatMap(({ entry, outcome }) =>
      outcome.missed
        .filter((span) => critical.has(span.entityType))
        .map((span) => `${entry.id}:${span.entityType}`),
    );

    expect(leaked).toEqual([]);
  });
});
