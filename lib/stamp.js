// A visible mark on a PDF: a QR code that opens the seal's page, with the seal id and a short caption.
// It is drawn BEFORE the PDF is sealed, so the seal covers it. That is why the id has to be known first:
// ask the service to reserve an id (POST /v1/seal/reserve), stamp, fingerprint the stamped file, then seal it
// under that id.
import qrcode from './qrcode.mjs';

export function qrMatrix(text) {
  const q = qrcode(0, 'M');
  q.addData(text, 'Byte');
  q.make();
  const n = q.getModuleCount();
  return { n, dark: (r, c) => q.isDark(r, c) };
}

// Draws the mark in the bottom right corner of the last page. Returns the stamped PDF bytes.
export async function stampPdf(pdfBytes, { url, id }, PDFLib) {
  const { PDFDocument, StandardFonts, rgb } = PDFLib;
  const doc = await PDFDocument.load(pdfBytes, { updateMetadata: false });
  const page = doc.getPages()[doc.getPageCount() - 1];
  const { width } = page.getSize();
  const font = await doc.embedFont(StandardFonts.Helvetica), bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const { n, dark } = qrMatrix(url);
  const quiet = 2, cell = Math.max(1.4, Math.min(2.2, 64 / (n + quiet * 2)));
  const side = (n + quiet * 2) * cell;
  const boxW = Math.max(side, 96), x0 = width - boxW - 22, y0 = 22;
  const pad = 4;
  page.drawRectangle({ x: x0 - pad, y: y0 - pad, width: boxW + pad * 2, height: side + 22 + pad * 2, color: rgb(1, 1, 1), borderColor: rgb(0.06, 0.06, 0.06), borderWidth: 0.6 });
  const qx = x0 + (boxW - side) / 2, qy = y0 + 22;
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (dark(r, c)) page.drawRectangle({ x: qx + (c + quiet) * cell, y: qy + (n - 1 - r + quiet) * cell, width: cell + 0.02, height: cell + 0.02, color: rgb(0, 0, 0) });
  page.drawText('SEALED', { x: x0, y: y0 + 12, size: 6.5, font: bold, color: rgb(0.12, 0.21, 1) });
  page.drawText(id, { x: x0, y: y0 + 5, size: 5.5, font, color: rgb(0.16, 0.16, 0.16) });
  page.drawText('Check at seal.extrafemi.com', { x: x0, y: y0, size: 4.8, font, color: rgb(0.42, 0.41, 0.38) });
  return doc.save({ useObjectStreams: false });
}
