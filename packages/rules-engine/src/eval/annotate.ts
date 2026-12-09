import type { EntityType } from '../types/index.js';

export interface ExpectedSpan {
  endOffset: number;
  entityType: EntityType;
  startOffset: number;
}

export interface AnnotatedText {
  expected: ExpectedSpan[];
  text: string;
}

const ANNOTATION = /\{\{([a-z_]+)\|([^}]+)\}\}/gu;

/**
 * Parses inline annotations such as `DNI {{dni|12345678}}` into plain text plus the
 * spans a perfect detector must find. Text without annotations is a false-positive trap.
 */
export function parseAnnotatedText(annotated: string): AnnotatedText {
  const expected: ExpectedSpan[] = [];
  let text = '';
  let cursor = 0;

  for (const match of annotated.matchAll(ANNOTATION)) {
    const [whole, entityType, value] = match;

    text += annotated.slice(cursor, match.index);

    const startOffset = text.length;

    text += value;
    expected.push({
      endOffset: text.length,
      entityType: entityType as EntityType,
      startOffset,
    });
    cursor = (match.index ?? 0) + (whole?.length ?? 0);
  }

  text += annotated.slice(cursor);

  return { expected, text };
}
