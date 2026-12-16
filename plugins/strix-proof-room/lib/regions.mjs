/**
 * Split a page into the regions a detector is allowed to match in.
 *
 * WHY THIS EXISTS
 *
 * Until v2 of the rule table every detector matched the whole document. That
 * made a page which DOCUMENTS verification indistinguishable from one that
 * PERFORMS it: a <code>crypto.subtle.verify</code> in a paragraph, or a
 * <script type="text/plain"> block quoting a page's own source, both counted as
 * running code. The scanner then advised a documentation page to inline signed
 * bytes it has no use for — and a tool that fires on things that are fine
 * teaches people to stop reading it.
 *
 * So text is sorted by what the browser will do with it:
 *
 *   script_exec  code that runs: inline <script> bodies whose type is
 *                executable, and on* handler attribute values
 *   script_data  <script> bodies the browser does not execute but the page
 *                USES: application/json and friends. Inlined signed bytes live
 *                here.
 *   script_text  <script> bodies that are a blob for a human: text/plain,
 *                text/template. A page offering its own instructions as
 *                copy-paste text is not thereby making a proof claim.
 *   markup       tags and attributes outside script bodies
 *   prose        what a reader sees, in the page's OWN voice
 *   code_sample  text the page quotes rather than asserts: inside <code>,
 *                <pre>, <kbd>, <samp>. A page naming VERIFIED in a table of
 *                what the word means is not announcing a verdict about itself,
 *                and a crypto.subtle.verify in a sentence is not a check.
 *
 * Each region is a LIST OF SEGMENTS carrying its offset in the original
 * document, not one joined string. Joining would let a line borrow context
 * from a line it never touches — which is exactly how a near-match detector
 * like fetch_context invents findings.
 *
 * <style> bodies belong to no region: CSS neither runs nor is read as prose.
 */

/** @typedef {{ text: string, offset: number }} Segment */

const SCRIPT_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const STYLE_RE = /<style\b[^>]*>[\s\S]*?<\/style\s*>/gi;
const TAG_RE = /<[^>]*>/g;
const HANDLER_RE = /\bon[a-z]+\s*=\s*(["'])([\s\S]*?)\1/gi;
const TYPE_RE = /\btype\s*=\s*["']?([^"'\s>]*)/i;

/**
 * Is this <script> something the browser will execute?
 * A missing type means JavaScript; so does an empty one.
 */
export function scriptTypeOf(attrs) {
  const m = TYPE_RE.exec(attrs || "");
  return (m ? m[1] : "").trim().toLowerCase();
}

/** Which region a <script> body belongs to, by its type attribute. */
export function scriptRegionOf(attrs, execTypes, dataTypes) {
  const t = scriptTypeOf(attrs);
  if (execTypes.includes(t)) return "script_exec";
  if (dataTypes.includes(t)) return "script_data";
  return "script_text";
}

/**
 * @param {string} html
 * @param {string[]} execTypes  rule table's script_exec_types
 * @param {string[]} quotedElements  rule table's quoted_elements
 * @param {string[]} dataTypes  rule table's script_data_types
 * @param {string[]} inlineTags  rule table's run_inline_tags: tags that do not
 *   end a run of prose (a <span> inside a sentence is the same sentence)
 * @returns {{script_exec: Segment[], script_data: Segment[], markup: Segment[], prose: Segment[], prose_runs: string[]}}
 */
export function regions(html, execTypes, quotedElements = [], dataTypes = [], inlineTags = []) {
  const out = { script_exec: [], script_data: [], script_text: [], markup: [], prose: [], code_sample: [], prose_runs: [] };
  const inline = new Set(inlineTags.map((t) => t.toLowerCase()));
  // A run is what a reader sees as one piece of text. It is closed by any tag
  // that is not inline, by quoted material, and by the edge of an outside span.
  let run = null;
  const flush = () => {
    if (run) { const text = run.join(" ").trim(); if (text) out.prose_runs.push(text); }
    run = null;
  };

  // Spans of quoted material. Text inside these is the page quoting a token,
  // not the page speaking. Nested quotes collapse into the outermost span.
  const quoted = [];
  for (const el of quotedElements) {
    const re = new RegExp(`<${el}\\b[^>]*>([\\s\\S]*?)</${el}\\s*>`, "gi");
    for (const m of html.matchAll(re)) quoted.push([m.index, m.index + m[0].length]);
  }
  const inQuoted = (i) => quoted.some(([a, b]) => i >= a && i < b);

  // Pass 1: carve out <script> and <style> elements, matched as whole elements.
  // Scanning for open tags alone would be wrong: a page that documents its own
  // markup contains the TEXT "<script ...>" inside a text/plain block, and that
  // is content, not an element.
  const carved = [];
  for (const m of html.matchAll(SCRIPT_RE)) {
    const attrs = m[1], body = m[2];
    const bodyOffset = m.index + m[0].indexOf(body, attrs.length);
    const kind = scriptRegionOf(attrs, execTypes, dataTypes);
    out[kind].push({ text: body, offset: bodyOffset });
    // The open tag itself is markup: src=, id=, and custom attributes live there.
    out.markup.push({ text: `<script${attrs}>`, offset: m.index });
    carved.push([m.index, m.index + m[0].length]);
  }
  for (const m of html.matchAll(STYLE_RE)) carved.push([m.index, m.index + m[0].length]);
  carved.sort((a, b) => a[0] - b[0]);

  // Pass 2: everything outside those elements splits into tags and text nodes.
  let cursor = 0;
  const outside = [];
  for (const [a, b] of carved) {
    if (a > cursor) outside.push({ text: html.slice(cursor, a), offset: cursor });
    cursor = Math.max(cursor, b);
  }
  if (cursor < html.length) outside.push({ text: html.slice(cursor), offset: cursor });

  // A text piece joins the current run when it is prose; quoted text closes it.
  const pushText = (text, at) => {
    if (inQuoted(at)) {
      flush();
      out.code_sample.push({ text, offset: at });
    } else {
      out.prose.push({ text, offset: at });
      (run ??= []).push(text);
    }
  };

  for (const seg of outside) {
    flush(); // a carved <script>/<style>, or the page edge, always ends a run
    let last = 0;
    for (const m of seg.text.matchAll(TAG_RE)) {
      if (m.index > last) pushText(seg.text.slice(last, m.index), seg.offset + last);
      out.markup.push({ text: m[0], offset: seg.offset + m.index });
      // An on* attribute is code, wherever it is written.
      for (const h of m[0].matchAll(HANDLER_RE)) {
        out.script_exec.push({ text: h[2], offset: seg.offset + m.index + h.index });
      }
      const name = (/^<\/?([a-zA-Z][a-zA-Z0-9-]*)/.exec(m[0]) || [])[1]?.toLowerCase();
      if (!name || !inline.has(name)) flush();
      last = m.index + m[0].length;
    }
    if (last < seg.text.length) pushText(seg.text.slice(last), seg.offset + last);
    flush();
  }
  return out;
}

const ALL_REGIONS = ["script_exec", "script_data", "script_text", "markup", "prose", "code_sample"];

/**
 * The segments a detector with this scope may match in, grouped BY REGION.
 *
 * Grouped rather than flattened because "prose_standalone" is a rule about
 * prose only. Flattening let it be applied to every region in a mixed scope,
 * which silently rejected any markup segment longer than the standalone limit
 * — so `<strix-verify evidence-id=... proof-base=...>` stopped counting as a
 * proof claim purely because the tag was long.
 *
 * @returns {Array<[string, Segment[]]>} [regionName, segments]
 */
export function segmentsFor(reg, scope) {
  const names = scope.includes("document")
    ? ALL_REGIONS
    : [...new Set(scope.map((s) => (s === "prose_standalone" ? "prose" : s)))];
  return names.map((n) => [n, reg[n] ?? []]);
}
