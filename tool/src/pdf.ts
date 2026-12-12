// BIX inside a PDF: attach a .bix as an embedded file, and find it again. Uses pdf-lib.
//
// pdf-lib writes the whole document anew. Attach the file before a PDF is signed or sealed;
// attaching afterwards breaks the PDF signature.

import pdfLib from 'pdf-lib'
import type { PDFArray as Arr, PDFDict as Dict } from 'pdf-lib'
import { BIX_EXTENSION, BIX_MEDIA_TYPE } from './bix.ts'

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
