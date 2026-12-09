import type { DetectionResult, EntityType } from '../types/index.js';
import type { ExpectedSpan } from './annotate.js';

export interface TypeScore {
  falseNegatives: number;
  falsePositives: number;
  f1: number;
  precision: number;
  recall: number;
  support: number;
  truePositives: number;
}

export interface CaseOutcome {
  missed: ExpectedSpan[];
  spurious: Pick<DetectionResult, 'endOffset' | 'entityType' | 'startOffset'>[];
}

export interface EvaluationReport {
  byType: Partial<Record<EntityType, TypeScore>>;
  overall: TypeScore;
}

type Detected = Pick<DetectionResult, 'endOffset' | 'entityType' | 'startOffset'>;

/**
 * A detection counts as a hit when it has the right type and overlaps the expected span.
 * Each detection and each expected span is matched at most once.
 */
export function compareCase(
  expected: readonly ExpectedSpan[],
  detections: readonly Detected[],
): CaseOutcome & { truePositives: ExpectedSpan[] } {
  const usedDetections = new Set<number>();
  const truePositives: ExpectedSpan[] = [];
  const missed: ExpectedSpan[] = [];

  for (const span of expected) {
    const index = detections.findIndex(
      (detection, candidate) =>
        !usedDetections.has(candidate) &&
        detection.entityType === span.entityType &&
        detection.startOffset < span.endOffset &&
        span.startOffset < detection.endOffset,
    );

    if (index === -1) {
      missed.push(span);
      continue;
    }

    usedDetections.add(index);
    truePositives.push(span);
  }

  const spurious = detections.filter((_, index) => !usedDetections.has(index));

  return { missed, spurious: [...spurious], truePositives };
}

export function buildReport(
  outcomes: readonly (CaseOutcome & { truePositives: ExpectedSpan[] })[],
): EvaluationReport {
  const counts = new Map<EntityType | 'overall', { fn: number; fp: number; tp: number }>();
  const bump = (key: EntityType | 'overall', field: 'fn' | 'fp' | 'tp') => {
    const current = counts.get(key) ?? { fn: 0, fp: 0, tp: 0 };

    current[field] += 1;
    counts.set(key, current);
  };

  for (const outcome of outcomes) {
    for (const span of outcome.truePositives) {
      bump(span.entityType, 'tp');
      bump('overall', 'tp');
    }

    for (const span of outcome.missed) {
      bump(span.entityType, 'fn');
      bump('overall', 'fn');
    }

    for (const detection of outcome.spurious) {
      bump(detection.entityType, 'fp');
      bump('overall', 'fp');
    }
  }

  const byType: Partial<Record<EntityType, TypeScore>> = {};

  for (const [key, value] of counts) {
    if (key !== 'overall') {
      byType[key] = score(value);
    }
  }

  return { byType, overall: score(counts.get('overall') ?? { fn: 0, fp: 0, tp: 0 }) };
}

function score({ fn, fp, tp }: { fn: number; fp: number; tp: number }): TypeScore {
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);

  return {
    f1: precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall),
    falseNegatives: fn,
    falsePositives: fp,
    precision,
    recall,
    support: tp + fn,
    truePositives: tp,
  };
}
