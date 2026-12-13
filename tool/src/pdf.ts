// BIX inside a PDF: attach a .bix as an embedded file, and find it again. Uses pdf-lib.
//
// pdf-lib writes the whole document anew. Attach the file before a PDF is signed or sealed;
// attaching afterwards breaks the PDF signature.

import pdfLib from 'pdf-lib'
import type { PDFArray as Arr, PDFDict as Dict } from 'pdf-lib'
import { BIX_EXTENSION, BIX_MEDIA_TYPE } from './bix.ts'
import { INVOICE_SIG_EXTENSION, INVOICE_SIG_MEDIA_TYPE, INVOICE_XML_NAMES } from './invoice-sig.ts'

const { PDFDocument, AFRelationship, PDFName, PDFDict, PDFArray, PDFString, PDFHexString, PDFRawStream, decodePDFRawStream } = pdfLib

/** The PDF with the .bix attached as an associated file (relation Supplement). Other attachments stay. */
export async function attachBix(pdf: Uint8Array, bix: Uint8Array, name: string, when: Date): Promise<Uint8Array> {
  const doc = await PDFDocument.load(pdf, { updateMetadata: false })
  await doc.attach(bix, name, {
    mimeType: BIX_MEDIA_TYPE,
    description: 'Business identity (BIX)',
    afRelationship: AFRelationship.Supplement,
    creationDate: when,
    modificationDate: when,
  })
  return doc.save({ useObjectStreams: false })
}

export interface Embedded {
  name: string
  bytes: Uint8Array
}

/** Every embedded file of the PDF, by walking the EmbeddedFiles name tree. */
export async function embeddedFiles(pdf: Uint8Array): Promise<Embedded[]> {
  const doc = await PDFDocument.load(pdf, { updateMetadata: false })
  const names = doc.catalog.lookupMaybe(PDFName.of('Names'), PDFDict)
  const root = names?.lookupMaybe(PDFName.of('EmbeddedFiles'), PDFDict)
  const out: Embedded[] = []
  const walk = (node: Dict, depth: number): void => {
    if (depth > 32) return
    const kids = node.lookupMaybe(PDFName.of('Kids'), PDFArray) as Arr | undefined
    if (kids) for (let i = 0; i < kids.size(); i++) walk(kids.lookup(i, PDFDict), depth + 1)
    const leaf = node.lookupMaybe(PDFName.of('Names'), PDFArray) as Arr | undefined
    if (!leaf) return
    for (let i = 0; i + 1 < leaf.size(); i += 2) {
      const key = leaf.lookup(i)
      const spec = leaf.lookupMaybe(i + 1, PDFDict)
      if (!spec) continue
      const label = spec.lookupMaybe(PDFName.of('UF'), PDFString, PDFHexString) ?? spec.lookupMaybe(PDFName.of('F'), PDFString, PDFHexString)
      const name = label ? label.decodeText() : key instanceof PDFString || key instanceof PDFHexString ? key.decodeText() : ''
      const ef = spec.lookupMaybe(PDFName.of('EF'), PDFDict)
      const stream = ef?.lookup(PDFName.of('F')) ?? ef?.lookup(PDFName.of('UF'))
      if (stream instanceof PDFRawStream) out.push({ name, bytes: decodePDFRawStream(stream).decode() })
    }
  }
  if (root) walk(root, 0)
  return out
}

/** The .bix files a PDF carries. */
export async function extractBix(pdf: Uint8Array): Promise<Embedded[]> {
  return (await embeddedFiles(pdf)).filter((f) => f.name.toLowerCase().endsWith(BIX_EXTENSION))
}

/**
 * The PDF with an invoice signature (spec section 15.4) attached beside the XML it signs, as an
 * associated file with relation Supplement. The XML and every other attachment stay as they are.
 * The signature must not carry a pdf hash: attaching it changes the PDF.
 */
export async function attachInvoiceSignature(pdf: Uint8Array, sig: Uint8Array, name: string, when: Date): Promise<Uint8Array> {
  const doc = await PDFDocument.load(pdf, { updateMetadata: false })
  await doc.attach(sig, name, {
    mimeType: INVOICE_SIG_MEDIA_TYPE,
    description: 'Invoice signature (Business Identity Exchange)',
    afRelationship: AFRelationship.Supplement,
    creationDate: when,
    modificationDate: when,
  })
  return doc.save({ useObjectStreams: false })
}

/**
 * The e-invoice XML a PDF carries, and the invoice signature beside it: the XML under one of the names
 * of ZUGFeRD, Factur-X or XRechnung (else the only .xml), the signature named after it with .bixsig.
 */
export async function invoiceParts(pdf: Uint8Array): Promise<{ xml?: Embedded; sig?: Embedded; all: Embedded[] }> {
  const all = await embeddedFiles(pdf)
  const lower = (f: Embedded): string => f.name.toLowerCase()
  const xmls = all.filter((f) => lower(f).endsWith('.xml'))
  const xml = xmls.find((f) => (INVOICE_XML_NAMES as readonly string[]).includes(lower(f))) ?? (xmls.length === 1 ? xmls[0] : undefined)
  const sig = xml ? all.find((f) => lower(f) === lower(xml) + INVOICE_SIG_EXTENSION) : undefined
  return { ...(xml ? { xml } : {}), ...(sig ? { sig } : {}), all }
}
