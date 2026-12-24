import { describe, expect, it } from "vitest";
import {
  SVG_MAX_ELEMENT_COUNT,
  SVG_MAX_NESTING_DEPTH,
  validateSafeStaticSvg,
} from "../src/index.js";

const encode = (value: string) => new TextEncoder().encode(value);

describe("Safe Static SVG validator (TC-02)", { tags: ["unit"] }, () => {
  it("TC-02.1: accepts valid static UML/Mermaid SVGs with styles, defs, gradients, markers, filters, and #id references", () => {
    const richSvg = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      "<!-- Order state diagram -->",
      '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 1200 800">',
      "  <title>Order State Machine</title>",
      "  <desc>Lifecycle transitions</desc>",
      "  <style>",
      "    .node { fill: url(#grad-1); stroke: #334155; stroke-width: 2; }",
      "    /* comment */ .label { font-family: sans-serif; font-size: 14px; }",
      "  </style>",
      "  <defs>",
      '    <linearGradient id="grad-1" x1="0" y1="0" x2="1" y2="1">',
      '      <stop offset="0%" stop-color="#f8fafc" />',
      '      <stop offset="100%" stop-color="#e2e8f0" />',
      "    </linearGradient>",
      '    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">',
      '      <path d="M 0 0 L 10 5 L 0 10 z" fill="#334155" />',
      "    </marker>",
      '    <clipPath id="clip-box"><rect x="0" y="0" width="100" height="50" /></clipPath>',
      '    <filter id="shadow"><feDropShadow dx="1" dy="2" stdDeviation="2" /></filter>',
      '    <symbol id="node-1"><rect width="120" height="48" rx="8" /></symbol>',
      "  </defs>",
      '  <g id="layer-1" filter="url(#shadow)" clip-path="url(#clip-box)">',
      '    <use href="#node-1" x="20" y="20" class="node" />',
      '    <use xlink:href="#node-1" x="220" y="20" style="fill: url(\'#grad-1\'); opacity: 0.95;" />',
      '    <path d="M 140 44 L 220 44" marker-end="url(#arrow)" />',
      '    <text x="80" y="48" class="label"><tspan>Created</tspan></text>',
      "  </g>",
      "</svg>",
    ].join("\n");

    expect(validateSafeStaticSvg(encode(richSvg))).toEqual({ ok: true });

    // With UTF-8 BOM and CDATA inside <style>
    const bomBytes = new Uint8Array([
      0xef,
      0xbb,
      0xbf,
      ...encode(
        '<svg xmlns="http://www.w3.org/2000/svg"><style><![CDATA[.a { fill: url("#g1"); }]]></style><defs><radialGradient id="g1"><stop offset="0%"/></radialGradient></defs><circle cx="10" cy="10" r="5" class="a"/></svg>',
      ),
    ]);
    expect(validateSafeStaticSvg(bomBytes)).toEqual({ ok: true });
  });

  it("TC-02.2: rejects forbidden script/interactive/SMIL/external elements and on* event attributes", () => {
    const forbiddenElements = [
      "<svg><script>alert(1)</script></svg>",
      "<svg><foreignObject><div>hi</div></foreignObject></svg>",
      '<svg><iframe src="https://evil.example"></iframe></svg>',
      '<svg><object data="x"></object></svg>',
      '<svg><embed src="x"/></svg>',
      "<svg><applet/></svg>",
      "<svg><audio/></svg>",
      "<svg><video/></svg>",
      "<svg><canvas/></svg>",
      "<svg><portal/></svg>",
      "<svg><handler/></svg>",
      '<svg><a href="#x"><rect width="10" height="10"/></a></svg>',
      "<svg><form><input/></form></svg>",
      '<svg><rect width="10" height="10"><animate attributeName="x" from="0" to="10" dur="1s"/></rect></svg>',
      '<svg><g><animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="1s"/></g></svg>',
      '<svg><g><animateMotion path="M0,0 L10,10" dur="1s"/></g></svg>',
      '<svg><rect><set attributeName="fill" to="red"/></rect></svg>',
      "<svg><rect><discard/></rect></svg>",
      '<svg><image href="https://evil.example/a.png"/></svg>',
      '<svg><filter><feImage href="#a"/></filter></svg>',
      "<svg><font-face-uri/></svg>",
      "<svg><unknownCustomTag/></svg>",
      "<svg><xhtml:script/></svg>",
    ];

    for (const sample of forbiddenElements) {
      const res = validateSafeStaticSvg(encode(sample));
      expect(res.ok, sample).toBe(false);
      if (!res.ok) expect(res.code, sample).toBe("SVG_UNSAFE_ELEMENT");
    }

    const eventAttrs = [
      '<svg onload="alert(1)"></svg>',
      '<svg><rect OnClick="alert(1)" width="10" height="10"/></svg>',
      '<svg><g onmouseover="evil()"></g></svg>',
      '<svg><rect svg:onfocus="evil()"/></svg>',
    ];

    for (const sample of eventAttrs) {
      const res = validateSafeStaticSvg(encode(sample));
      expect(res.ok, sample).toBe(false);
      if (!res.ok) expect(res.code, sample).toBe("SVG_UNSAFE_ATTRIBUTE");
    }
  });

  it("TC-02.3: rejects DOCTYPE/ENTITY, non-xml PIs, unsafe URIs, and unsafe CSS in style/<style>", () => {
    for (const dtdSample of [
      '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd"><svg/>',
      '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg/>',
      '<!ENTITY foo "bar"><svg/>',
      "<svg><!ELEMENT rect EMPTY></svg>",
      "<svg><!ATTLIST rect id ID #IMPLIED></svg>",
      "<svg><!NOTATION gif SYSTEM 'gif'></svg>",
    ]) {
      const res = validateSafeStaticSvg(encode(dtdSample));
      expect(res.ok, dtdSample).toBe(false);
      if (!res.ok) expect(res.code, dtdSample).toBe("SVG_DOCTYPE_FORBIDDEN");
    }

    for (const piSample of [
      '<?xml-stylesheet type="text/css" href="https://evil.example/a.css"?><svg/>',
      '<?xml version="1.0"?><?xml version="1.0"?><svg/>',
      "<svg><?target data?></svg>",
    ]) {
      const res = validateSafeStaticSvg(encode(piSample));
      expect(res.ok, piSample).toBe(false);
      if (!res.ok) expect(res.code, piSample).toBe("SVG_INVALID_XML");
    }

    for (const uriSample of [
      '<svg><use href="https://evil.example/s.svg#id"/></svg>',
      '<svg><use href="http://evil.example/s.svg#id"/></svg>',
      '<svg><use xlink:href="javascript:alert(1)"/></svg>',
      '<svg><use href="&#106;avascript:alert(1)"/></svg>',
      '<svg><use href="vbscript:msgbox(1)"/></svg>',
      '<svg><use href="data:image/svg+xml;base64,PHN2Zy8+"/></svg>',
      '<svg><use href="file:///etc/passwd"/></svg>',
      '<svg><use href="//evil.example/a.svg#id"/></svg>',
      '<svg><use href="relative.svg#id"/></svg>',
      '<svg><use href="#"/></svg>',
      '<svg><rect fill="url(https://evil.example/x)"/></svg>',
      '<svg><rect fill="url(data:image/png;base64,AA==)"/></svg>',
      '<svg><rect data-x="javascript:alert(1)"/></svg>',
      '<svg xmlns:x="javascript:alert(1)"/>',
    ]) {
      const res = validateSafeStaticSvg(encode(uriSample));
      expect(res.ok, uriSample).toBe(false);
      if (!res.ok) expect(res.code, uriSample).toBe("SVG_UNSAFE_URI");
    }

    for (const styleSample of [
      '<svg><style>@import url("https://evil.example/a.css");</style></svg>',
      '<svg><style><![CDATA[@import "https://evil.example/a.css";]]></style></svg>',
      "<svg><style>.a { fill: url(https://evil.example/x); }</style></svg>",
      '<svg><style>.a { fill: \\75rl("https://evil.example/x"); }</style></svg>',
      "<svg><style>.a { background: expr/*x*/ession(alert(1)); }</style></svg>",
      '<svg><rect style="background: expression(alert(1))"/></svg>',
      '<svg><rect style="-moz-binding: url(#x)"/></svg>',
      '<svg><rect style="behavior: url(#default#VML)"/></svg>',
      '<svg><rect style="background: url(javascript:alert(1))"/></svg>',
      '<svg><rect style="fill: url(#unclosed"/></svg>',
    ]) {
      const res = validateSafeStaticSvg(encode(styleSample));
      expect(res.ok, styleSample).toBe(false);
      if (!res.ok) expect(res.code, styleSample).toBe("SVG_UNSAFE_STYLE");
    }
  });

  it("TC-02.4: rejects malformed XML, invalid UTF-8, NUL/control bytes, wrong/multiple roots, and depth/count DoS", () => {
    const invalidSamples: Uint8Array[] = [
      new Uint8Array(0),
      Uint8Array.from([0xff, 0xfe, 0x00]), // invalid UTF-8
      encode("<svg>\u0000</svg>"), // NUL byte
      encode("<svg>\u0007</svg>"), // illegal control char
      encode("<html></html>"), // non-svg root
      encode("<svg/><svg/>"), // double root
      encode("<svg><g></svg>"), // unclosed tag
      encode("<svg><g></rect></svg>"), // mismatched tag
      encode("<svg><!-- bad -- comment --></svg>"), // -- inside comment
      encode("<svg><![CDATA[outside style]]></svg>"), // CDATA outside <style>
      encode("stray text<svg/>"), // text outside root
      encode('<svg width="10" width="20"/>'), // duplicate attribute
      encode('<svg width="10<20"/>'), // < in attribute
      encode("<svg width=10/>"), // unquoted attribute
      encode("<svg"), // truncated tag
    ];

    for (const sample of invalidSamples) {
      const res = validateSafeStaticSvg(sample);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("SVG_INVALID_XML");
    }

    // Depth boundary: 64 passes, 65 fails
    const makeNested = (depth: number) =>
      `<svg>${"<g>".repeat(depth - 1)}${"</g>".repeat(depth - 1)}</svg>`;
    expect(
      validateSafeStaticSvg(encode(makeNested(SVG_MAX_NESTING_DEPTH))),
    ).toEqual({ ok: true });
    const tooDeep = validateSafeStaticSvg(
      encode(makeNested(SVG_MAX_NESTING_DEPTH + 1)),
    );
    expect(tooDeep.ok).toBe(false);
    if (!tooDeep.ok) expect(tooDeep.code).toBe("SVG_INVALID_XML");

    // Element count boundary: 10,000 passes, 10,001 fails
    const makeMany = (count: number) =>
      `<svg>${"<rect/>".repeat(count - 1)}</svg>`;
    expect(
      validateSafeStaticSvg(encode(makeMany(SVG_MAX_ELEMENT_COUNT))),
    ).toEqual({ ok: true });
    const tooMany = validateSafeStaticSvg(
      encode(makeMany(SVG_MAX_ELEMENT_COUNT + 1)),
    );
    expect(tooMany.ok).toBe(false);
    if (!tooMany.ok) expect(tooMany.code).toBe("SVG_INVALID_XML");
  });

  it("TC-02.5: handles XML entities, CSS escapes/comments, url() token boundaries, namespaces, and attribute CSS checks", () => {
    // Valid svg:-prefixed root and children, XML named/hex/dec entities, benign url identifiers, CSS literal escapes and unclosed trailing comment
    const validEdgeSvg = [
      '<svg:svg xmlns:svg="http://www.w3.org/2000/svg">',
      '  <svg:title data-note="&lt;ok&gt; &amp; &quot;quoted&quot; &apos;s&apos; &unknown; &#x41; &#x0; &#0;">Title</svg:title>',
      '  <svg:style>.a { content: "curl(x) url not-a-call"; \\-custom: \\0 1; /* trailing unclosed comment</svg:style>',
      '  <svg:rect x="0" y="0" width="10" height="10" />',
      "</svg:svg>",
    ].join("\n");
    expect(validateSafeStaticSvg(encode(validEdgeSvg))).toEqual({ ok: true });

    // Hex entity obfuscated javascript: URI
    expect(
      validateSafeStaticSvg(
        encode('<svg><use href="&#x6a;avascript:alert(1)"/></svg>'),
      ),
    ).toMatchObject({ ok: false, code: "SVG_UNSAFE_URI" });

    // Unsafe fragment characters in href / url()
    for (const badFrag of [
      '<svg><use href="#a b"/></svg>',
      '<svg><use href="#a#b"/></svg>',
      '<svg><rect fill="url(#a(b))"/></svg>',
    ]) {
      expect(validateSafeStaticSvg(encode(badFrag)), badFrag).toMatchObject({
        ok: false,
        code: "SVG_UNSAFE_URI",
      });
    }

    // vbscript in namespace URI and unsafe CSS constructs in non-style attributes
    expect(
      validateSafeStaticSvg(encode('<svg xmlns:x="vbscript:msgbox(1)"/>')),
    ).toMatchObject({ ok: false, code: "SVG_UNSAFE_URI" });

    for (const attrCss of [
      '<svg><rect data-x="expression(alert(1))"/></svg>',
      '<svg><rect data-x="-moz-binding: url(#x)"/></svg>',
      '<svg><rect data-x="behavior: url(#x)"/></svg>',
      '<svg><rect data-x="@import url(#x)"/></svg>',
    ]) {
      expect(validateSafeStaticSvg(encode(attrCss)), attrCss).toMatchObject({
        ok: false,
        code: "SVG_UNSAFE_STYLE",
      });
    }

    // Foreign namespace on otherwise allowed element name
    expect(
      validateSafeStaticSvg(encode("<svg><foo:rect/></svg>")),
    ).toMatchObject({ ok: false, code: "SVG_UNSAFE_ELEMENT" });
  });

  it("TC-02.6: rejects malformed XML declarations, comments, CDATA, tags, attributes, and BOM/non-character edges", () => {
    const malformedCases = [
      "<svg>\ufffe</svg>", // illegal XML non-character 0xFFFE
      "<svg>\uffff</svg>", // illegal XML non-character 0xFFFF
      "<svg>bad ]]> text</svg>", // ]]> in text
      "<svg></svg><", // trailing '<' at EOF
      '<?xml version="1.0"', // unterminated PI
      "<svg><!-- unterminated comment", // unterminated comment
      "<svg><style><![CDATA[unterminated", // unterminated CDATA
      "<svg><!UNKNOWN decl></svg>", // unsupported <! declaration
      "</svg>", // closing tag with empty stack
      "<svg></1bad></svg>", // invalid closing tag name
      "<svg></svg", // malformed closing tag (EOF)
      "<svg></svg extra>", // malformed closing tag (trailing chars)
      "<1bad/>", // invalid opening tag name
      "<svg><:rect/></svg>", // empty namespace prefix
      "<svg><svg:/></svg>", // empty local name
      "<svg><a:b:c/></svg>", // multiple colons in element name
      '<svg width="10"height="20"/>', // missing whitespace before attribute
      '<svg 1bad="1"/>', // invalid attribute name
      "<svg width/>", // missing '=' after attribute
      '<svg width="unterminated/>', // unterminated attribute value
      "<!-- comment only -->", // missing root <svg>
    ];

    for (const sample of malformedCases) {
      const res = validateSafeStaticSvg(encode(sample));
      expect(res.ok, sample).toBe(false);
      if (!res.ok) expect(res.code, sample).toBe("SVG_INVALID_XML");
    }
  });
});
