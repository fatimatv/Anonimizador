import { PDFDocument, StandardFonts } from 'pdf-lib';
import { describe, expect, it } from 'vitest';
import { OutputRendererService } from '../src/modules/anonymization/output-renderer.service.js';
import { extractPdfTextMap } from '../src/modules/processing/pdf-text-map.service.js';

// Wide glyphs first, narrow glyphs after: a fixed width per character misplaces the target.
const line =
  'WWMM WWMM WWMM WWMM WWMM TARGETWORD illi lill illi illi illi illi illi illi illi illi illi fin';
const target = 'TARGETWORD';
const size = 11;

async function measure(fontName: StandardFonts) {
  const document = await PDFDocument.create();
  const font = await document.embedFont(fontName);

  document.addPage([595, 842]).drawText(line, { font, size, x: 50, y: 780 });

  const original = Buffer.from(await document.save());
  const startOffset = line.indexOf(target);
  const endOffset = startOffset + target.length;
  const rendered = await new OutputRendererService(null).render({
    format: 'pdf',
    originalPdfBuffer: original,
    redactions: [{ endOffset, startOffset }],
    text: line,
  });
  const afterMap = await extractPdfTextMap({ buffer: rendered.buffer });
  const trailing = afterMap.spans.find((span) => span.text.includes('fin'));
  // pdf-lib draws without kerning, so measure glyph by glyph like it is drawn.
  const widthOf = (text: string) =>
    [...text].reduce((sum, character) => sum + font.widthOfTextAtSize(character, size), 0);
  const expectedX = 50 + widthOf(line.slice(0, endOffset));
  const linearX = 50 + widthOf(line) * (endOffset / line.length);

  expect(afterMap.text).not.toContain(target);
  expect(trailing).toBeDefined();

  return {
    linearError: Math.abs(linearX - expectedX),
    realError: Math.abs((trailing?.x ?? 0) - expectedX),
  };
}

describe('pdf redaction geometry', () => {
  it('is nearly exact when the original font matches the measuring font', async () => {
    const { linearError, realError } = await measure(StandardFonts.Helvetica);

    expect(linearError).toBeGreaterThan(15); // the old assumption would have missed by this much
    expect(realError).toBeLessThan(5);
  });

  it('is still much closer than a fixed width per character with another font', async () => {
    const { linearError, realError } = await measure(StandardFonts.TimesRoman);

    expect(realError).toBeLessThan(linearError);
  });
});
