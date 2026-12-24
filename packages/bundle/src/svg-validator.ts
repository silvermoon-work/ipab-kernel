export type SvgValidationErrorCode =
  | "SVG_INVALID_XML"
  | "SVG_DOCTYPE_FORBIDDEN"
  | "SVG_UNSAFE_ELEMENT"
  | "SVG_UNSAFE_ATTRIBUTE"
  | "SVG_UNSAFE_URI"
  | "SVG_UNSAFE_STYLE";

export type SvgValidationFailure = {
  readonly ok: false;
  readonly code: SvgValidationErrorCode;
  readonly message: string;
};

export type SvgValidationResult = { readonly ok: true } | SvgValidationFailure;

export const SVG_MAX_NESTING_DEPTH = 64;
export const SVG_MAX_ELEMENT_COUNT = 10_000;

function hasIllegalXmlControlChar(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) ||
      code === 0xfffe ||
      code === 0xffff
    ) {
      return true;
    }
  }
  return false;
}

const XML_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9._:-]*$/u;

const EXPLICITLY_FORBIDDEN_ELEMENTS = new Set([
  "script",
  "foreignobject",
  "iframe",
  "object",
  "embed",
  "applet",
  "audio",
  "video",
  "canvas",
  "portal",
  "handler",
  "a",
  "form",
  "input",
  "animate",
  "animatetransform",
  "animatemotion",
  "animatecolor",
  "set",
  "discard",
  "image",
  "feimage",
  "font-face-uri",
]);

const ALLOWED_SVG_ELEMENTS = new Set([
  "svg",
  "g",
  "defs",
  "symbol",
  "use",
  "title",
  "desc",
  "metadata",
  "rect",
  "circle",
  "ellipse",
  "line",
  "polyline",
  "polygon",
  "path",
  "text",
  "tspan",
  "textPath",
  "linearGradient",
  "radialGradient",
  "stop",
  "pattern",
  "clipPath",
  "mask",
  "marker",
  "filter",
  "feGaussianBlur",
  "feOffset",
  "feMerge",
  "feMergeNode",
  "feBlend",
  "feColorMatrix",
  "feComponentTransfer",
  "feFuncR",
  "feFuncG",
  "feFuncB",
  "feFuncA",
  "feComposite",
  "feDropShadow",
  "feFlood",
  "feMorphology",
  "feTile",
  "feTurbulence",
  "style",
  "switch",
  "view",
]);

const FORBIDDEN_DECLARATION_PREFIXES = [
  "<!doctype",
  "<!entity",
  "<!element",
  "<!attlist",
  "<!notation",
];

function fail(
  code: SvgValidationErrorCode,
  message: string,
): SvgValidationFailure {
  return Object.freeze({ ok: false, code, message });
}

function isXmlWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

function skipWhitespace(input: string, pos: number): number {
  let i = pos;
  while (i < input.length && isXmlWhitespace(input[i]!)) {
    i++;
  }
  return i;
}

function decodeXmlEntities(raw: string): string {
  if (!raw.includes("&")) return raw;
  return raw.replace(
    /&(?:#x([0-9a-fA-F]+)|#([0-9]+)|([a-zA-Z]+));/gu,
    (
      match,
      hex: string | undefined,
      dec: string | undefined,
      name: string | undefined,
    ) => {
      if (hex !== undefined) {
        const cp = Number.parseInt(hex, 16);
        if (cp > 0 && cp <= 0x10ffff) return String.fromCodePoint(cp);
        return match;
      }
      if (dec !== undefined) {
        const cp = Number.parseInt(dec, 10);
        if (cp > 0 && cp <= 0x10ffff) return String.fromCodePoint(cp);
        return match;
      }
      switch (name) {
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "amp":
          return "&";
        case "quot":
          return '"';
        case "apos":
          return "'";
        default:
          return match;
      }
    },
  );
}

function normalizeCssForInspection(css: string): string {
  // Strip CSS comments (including unclosed trailing comments)
  let cleaned = "";
  let i = 0;
  while (i < css.length) {
    if (css[i] === "/" && css[i + 1] === "*") {
      const end = css.indexOf("*/", i + 2);
      if (end === -1) break;
      i = end + 2;
    } else {
      cleaned += css[i]!;
      i++;
    }
  }
  // Decode CSS backslash escapes so obfuscations like \75rl(...) or \65xpression( are caught
  return cleaned.replace(
    /\\(?:([0-9a-fA-F]{1,6})[ \t\r\n\f]?|([^\r\n\f]))/gu,
    (_m, hex: string | undefined, literal: string | undefined) => {
      if (hex !== undefined) {
        const cp = Number.parseInt(hex, 16);
        if (cp > 0 && cp <= 0x10ffff) return String.fromCodePoint(cp);
        return "";
      }
      return literal ?? "";
    },
  );
}

function isSafeFragmentReference(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed.startsWith("#") || trimmed.length <= 1) return false;
  for (let i = 1; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (
      isXmlWhitespace(ch) ||
      ch === "#" ||
      ch === '"' ||
      ch === "'" ||
      ch === "(" ||
      ch === ")" ||
      ch === "<" ||
      ch === ">"
    ) {
      return false;
    }
  }
  return true;
}

function validateUrlCalls(
  text: string,
  errorCode: SvgValidationErrorCode,
): SvgValidationResult | null {
  const lower = text.toLowerCase();
  let searchFrom = 0;
  while (searchFrom < lower.length) {
    const idx = lower.indexOf("url", searchFrom);
    if (idx === -1) break;
    // Ensure "url" is not part of a longer identifier (e.g. "curl(")
    if (idx > 0 && /[a-z0-9_-]/u.test(lower[idx - 1]!)) {
      searchFrom = idx + 3;
      continue;
    }
    let pos = skipWhitespace(lower, idx + 3);
    if (lower[pos] !== "(") {
      searchFrom = idx + 3;
      continue;
    }
    pos++;
    const closeIdx = text.indexOf(")", pos);
    if (closeIdx === -1) {
      return fail(errorCode, "Unterminated url(...) expression in SVG.");
    }
    let inner = text.slice(pos, closeIdx).trim();
    if (
      (inner.startsWith('"') && inner.endsWith('"') && inner.length >= 2) ||
      (inner.startsWith("'") && inner.endsWith("'") && inner.length >= 2)
    ) {
      inner = inner.slice(1, -1).trim();
    }
    if (!isSafeFragmentReference(inner)) {
      return fail(
        errorCode,
        `Unsafe url(...) reference "${inner}" in SVG; only in-document #id fragments are allowed.`,
      );
    }
    searchFrom = closeIdx + 1;
  }
  return null;
}

function validateCssContent(rawCss: string): SvgValidationResult | null {
  const normalized = normalizeCssForInspection(rawCss);
  const lower = normalized.toLowerCase();
  if (lower.includes("@import")) {
    return fail("SVG_UNSAFE_STYLE", "CSS @import is forbidden in SVG styles.");
  }
  if (lower.includes("javascript:") || lower.includes("vbscript:")) {
    return fail(
      "SVG_UNSAFE_STYLE",
      "Script URI schemes are forbidden in SVG styles.",
    );
  }
  if (/expression\s*\(/u.test(lower)) {
    return fail(
      "SVG_UNSAFE_STYLE",
      "CSS expression() is forbidden in SVG styles.",
    );
  }
  if (lower.includes("-moz-binding")) {
    return fail(
      "SVG_UNSAFE_STYLE",
      "CSS -moz-binding is forbidden in SVG styles.",
    );
  }
  if (/behavior\s*:/u.test(lower)) {
    return fail(
      "SVG_UNSAFE_STYLE",
      "CSS behavior property is forbidden in SVG styles.",
    );
  }
  return validateUrlCalls(normalized, "SVG_UNSAFE_STYLE");
}

function validateAttribute(
  attrName: string,
  rawValue: string,
): SvgValidationResult | null {
  const lowerName = attrName.toLowerCase();
  const colonIdx = lowerName.lastIndexOf(":");
  const localLower =
    colonIdx === -1 ? lowerName : lowerName.slice(colonIdx + 1);

  if (localLower.startsWith("on") && localLower.length > 2) {
    return fail(
      "SVG_UNSAFE_ATTRIBUTE",
      `Event handler attribute "${attrName}" is forbidden in static SVG.`,
    );
  }

  const decoded = decodeXmlEntities(rawValue);

  if (lowerName === "xmlns" || lowerName.startsWith("xmlns:")) {
    const compact = decoded.replace(/\s+/gu, "").toLowerCase();
    if (compact.startsWith("javascript:") || compact.startsWith("vbscript:")) {
      return fail(
        "SVG_UNSAFE_URI",
        `Unsafe namespace URI in attribute "${attrName}".`,
      );
    }
    return null;
  }

  if (localLower === "href") {
    if (!isSafeFragmentReference(decoded)) {
      return fail(
        "SVG_UNSAFE_URI",
        `Attribute "${attrName}" may only reference an in-document #id fragment.`,
      );
    }
    return null;
  }

  if (localLower === "style") {
    return validateCssContent(decoded);
  }

  const normalized = normalizeCssForInspection(decoded);
  const lowerValue = normalized.toLowerCase();
  const compactValue = lowerValue.replace(/\s+/gu, "");
  if (
    compactValue.includes("javascript:") ||
    compactValue.includes("vbscript:")
  ) {
    return fail(
      "SVG_UNSAFE_URI",
      `Unsafe script URI scheme in attribute "${attrName}".`,
    );
  }
  if (
    /expression\s*\(/u.test(lowerValue) ||
    lowerValue.includes("-moz-binding") ||
    /behavior\s*:/u.test(lowerValue) ||
    lowerValue.includes("@import")
  ) {
    return fail(
      "SVG_UNSAFE_STYLE",
      `Unsafe CSS construct in attribute "${attrName}".`,
    );
  }
  return validateUrlCalls(normalized, "SVG_UNSAFE_URI");
}

function classifyElementName(
  tagName: string,
): { readonly ok: true; readonly localName: string } | SvgValidationFailure {
  const colonIdx = tagName.indexOf(":");
  let prefix = "";
  let localName = tagName;
  if (colonIdx !== -1) {
    prefix = tagName.slice(0, colonIdx);
    localName = tagName.slice(colonIdx + 1);
    if (!prefix || !localName || localName.includes(":")) {
      return fail("SVG_INVALID_XML", `Invalid XML element name "${tagName}".`);
    }
  }
  const localLower = localName.toLowerCase();
  if (EXPLICITLY_FORBIDDEN_ELEMENTS.has(localLower)) {
    return fail(
      "SVG_UNSAFE_ELEMENT",
      `SVG element "<${tagName}>" is forbidden in safe static SVG.`,
    );
  }
  if (prefix !== "" && prefix !== "svg") {
    return fail(
      "SVG_UNSAFE_ELEMENT",
      `Foreign namespace SVG element "<${tagName}>" is not allowed.`,
    );
  }
  if (!ALLOWED_SVG_ELEMENTS.has(localName)) {
    return fail(
      "SVG_UNSAFE_ELEMENT",
      `SVG element "<${tagName}>" is not in the safe static SVG allowlist.`,
    );
  }
  return { ok: true, localName };
}

export function validateSafeStaticSvg(bytes: Uint8Array): SvgValidationResult {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    return fail("SVG_INVALID_XML", "SVG content cannot be empty.");
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return fail("SVG_INVALID_XML", "SVG content is not valid UTF-8.");
  }

  if (text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1);
  }

  if (hasIllegalXmlControlChar(text)) {
    return fail(
      "SVG_INVALID_XML",
      "SVG content contains NUL or illegal XML control characters.",
    );
  }

  const len = text.length;
  let pos = 0;
  let xmlDeclSeen = false;
  let rootSeen = false;
  let elementCount = 0;
  const stack: Array<{ readonly tagName: string; readonly localName: string }> =
    [];
  const styleBuffers: string[][] = [];

  while (pos < len) {
    const ch = text[pos]!;
    if (ch !== "<") {
      const nextTag = text.indexOf("<", pos);
      const chunk = nextTag === -1 ? text.slice(pos) : text.slice(pos, nextTag);
      if (chunk.includes("]]>")) {
        return fail("SVG_INVALID_XML", 'Illegal "]]>" sequence in XML text.');
      }
      if (stack.length === 0) {
        if (chunk.trim().length > 0) {
          return fail(
            "SVG_INVALID_XML",
            "Unexpected text outside the root <svg> element.",
          );
        }
      } else if (styleBuffers.length > 0) {
        styleBuffers[styleBuffers.length - 1]!.push(decodeXmlEntities(chunk));
      }
      pos = nextTag === -1 ? len : nextTag;
      continue;
    }

    // Starts with "<"
    if (pos + 1 >= len) {
      return fail("SVG_INVALID_XML", "Unexpected end of SVG after '<'.");
    }

    const next = text[pos + 1]!;

    // Processing instruction: <? ... ?>
    if (next === "?") {
      const endPi = text.indexOf("?>", pos + 2);
      if (endPi === -1) {
        return fail(
          "SVG_INVALID_XML",
          "Unterminated XML processing instruction.",
        );
      }
      const piBody = text.slice(pos + 2, endPi);
      const isLeadingXmlDecl =
        !rootSeen &&
        !xmlDeclSeen &&
        pos === 0 &&
        piBody.startsWith("xml") &&
        (piBody.length === 3 || isXmlWhitespace(piBody[3]!));
      if (!isLeadingXmlDecl) {
        return fail(
          "SVG_INVALID_XML",
          "XML processing instructions other than a leading <?xml ...?> declaration are forbidden.",
        );
      }
      xmlDeclSeen = true;
      pos = endPi + 2;
      continue;
    }

    // Comment, CDATA, or DTD declaration: <! ... >
    if (next === "!") {
      if (text.startsWith("<!--", pos)) {
        const endComment = text.indexOf("-->", pos + 4);
        if (endComment === -1) {
          return fail("SVG_INVALID_XML", "Unterminated XML comment.");
        }
        const commentBody = text.slice(pos + 4, endComment);
        if (commentBody.includes("--")) {
          return fail("SVG_INVALID_XML", 'XML comment cannot contain "--".');
        }
        pos = endComment + 3;
        continue;
      }

      if (text.startsWith("<![CDATA[", pos)) {
        const endCdata = text.indexOf("]]>", pos + 9);
        if (endCdata === -1) {
          return fail("SVG_INVALID_XML", "Unterminated CDATA section.");
        }
        const top = stack[stack.length - 1];
        if (top === undefined || top.localName !== "style") {
          return fail(
            "SVG_INVALID_XML",
            "CDATA sections are only permitted inside <style> elements.",
          );
        }
        styleBuffers[styleBuffers.length - 1]!.push(
          text.slice(pos + 9, endCdata),
        );
        pos = endCdata + 3;
        continue;
      }

      const probe = text.slice(pos, pos + 12).toLowerCase();
      for (const prefix of FORBIDDEN_DECLARATION_PREFIXES) {
        if (
          probe.startsWith(prefix) &&
          (probe.length === prefix.length ||
            isXmlWhitespace(probe[prefix.length]!) ||
            probe[prefix.length] === ">" ||
            probe[prefix.length] === "[")
        ) {
          return fail(
            "SVG_DOCTYPE_FORBIDDEN",
            "XML DOCTYPE and DTD declarations are forbidden in static SVG.",
          );
        }
      }

      return fail(
        "SVG_INVALID_XML",
        "Unsupported XML declaration in SVG content.",
      );
    }

    // Closing tag: </name>
    if (next === "/") {
      const nameStart = pos + 2;
      let nameEnd = nameStart;
      while (
        nameEnd < len &&
        !isXmlWhitespace(text[nameEnd]!) &&
        text[nameEnd] !== ">"
      ) {
        nameEnd++;
      }
      const closeName = text.slice(nameStart, nameEnd);
      if (!XML_NAME_PATTERN.test(closeName)) {
        return fail(
          "SVG_INVALID_XML",
          `Invalid XML closing tag name "${closeName}".`,
        );
      }
      const afterName = skipWhitespace(text, nameEnd);
      if (afterName >= len || text[afterName] !== ">") {
        return fail(
          "SVG_INVALID_XML",
          `Malformed XML closing tag "</${closeName}".`,
        );
      }
      const popped = stack.pop();
      if (popped === undefined || popped.tagName !== closeName) {
        return fail(
          "SVG_INVALID_XML",
          `Mismatched XML closing tag "</${closeName}>".`,
        );
      }
      if (popped.localName === "style") {
        const closedStyleBuffer = styleBuffers.pop()!;
        const styleError = validateCssContent(closedStyleBuffer.join(""));
        if (styleError !== null) return styleError;
      }
      pos = afterName + 1;
      continue;
    }

    // Opening or self-closing tag: <name attr="val" ...>
    const nameStart = pos + 1;
    let nameEnd = nameStart;
    while (
      nameEnd < len &&
      !isXmlWhitespace(text[nameEnd]!) &&
      text[nameEnd] !== ">" &&
      text[nameEnd] !== "/"
    ) {
      nameEnd++;
    }
    const tagName = text.slice(nameStart, nameEnd);
    if (!XML_NAME_PATTERN.test(tagName)) {
      return fail(
        "SVG_INVALID_XML",
        `Invalid XML opening tag name "${tagName}".`,
      );
    }

    if (stack.length === 0) {
      if (rootSeen) {
        return fail(
          "SVG_INVALID_XML",
          "SVG document must contain exactly one root <svg> element.",
        );
      }
      const rootLocal = tagName.includes(":")
        ? tagName.slice(tagName.indexOf(":") + 1)
        : tagName;
      if (rootLocal !== "svg") {
        return fail(
          "SVG_INVALID_XML",
          `Root element must be <svg>, got <${tagName}>.`,
        );
      }
      rootSeen = true;
    }

    elementCount++;
    if (elementCount > SVG_MAX_ELEMENT_COUNT) {
      return fail(
        "SVG_INVALID_XML",
        `SVG exceeds maximum element count of ${String(SVG_MAX_ELEMENT_COUNT)}.`,
      );
    }

    if (stack.length + 1 > SVG_MAX_NESTING_DEPTH) {
      return fail(
        "SVG_INVALID_XML",
        `SVG exceeds maximum nesting depth of ${String(SVG_MAX_NESTING_DEPTH)}.`,
      );
    }

    const classified = classifyElementName(tagName);
    if (!classified.ok) return classified;

    // Parse attributes
    let cursor = nameEnd;
    let selfClosing = false;
    const seenAttrs = new Set<string>();

    while (cursor < len) {
      const wsStart = cursor;
      cursor = skipWhitespace(text, cursor);
      if (cursor >= len) {
        return fail(
          "SVG_INVALID_XML",
          `Unterminated opening tag "<${tagName}".`,
        );
      }
      if (text[cursor] === ">") {
        cursor++;
        break;
      }
      if (text[cursor] === "/" && text[cursor + 1] === ">") {
        selfClosing = true;
        cursor += 2;
        break;
      }
      if (cursor === wsStart) {
        return fail(
          "SVG_INVALID_XML",
          `Missing whitespace before attribute in "<${tagName}>".`,
        );
      }
      const attrStart = cursor;
      while (
        cursor < len &&
        !isXmlWhitespace(text[cursor]!) &&
        text[cursor] !== "=" &&
        text[cursor] !== ">" &&
        text[cursor] !== "/"
      ) {
        cursor++;
      }
      const attrName = text.slice(attrStart, cursor);
      if (!XML_NAME_PATTERN.test(attrName)) {
        return fail(
          "SVG_INVALID_XML",
          `Invalid attribute name "${attrName}" in "<${tagName}>".`,
        );
      }
      if (seenAttrs.has(attrName)) {
        return fail(
          "SVG_INVALID_XML",
          `Duplicate attribute "${attrName}" in "<${tagName}>".`,
        );
      }
      seenAttrs.add(attrName);

      cursor = skipWhitespace(text, cursor);
      if (cursor >= len || text[cursor] !== "=") {
        return fail(
          "SVG_INVALID_XML",
          `Expected "=" after attribute "${attrName}" in "<${tagName}>".`,
        );
      }
      cursor = skipWhitespace(text, cursor + 1);
      if (cursor >= len || (text[cursor] !== '"' && text[cursor] !== "'")) {
        return fail(
          "SVG_INVALID_XML",
          `Expected quoted value for attribute "${attrName}" in "<${tagName}>".`,
        );
      }
      const quote = text[cursor]!;
      cursor++;
      const valStart = cursor;
      const valEnd = text.indexOf(quote, valStart);
      if (valEnd === -1) {
        return fail(
          "SVG_INVALID_XML",
          `Unterminated value for attribute "${attrName}" in "<${tagName}>".`,
        );
      }
      const rawValue = text.slice(valStart, valEnd);
      if (rawValue.includes("<")) {
        return fail(
          "SVG_INVALID_XML",
          `Illegal "<" character inside attribute "${attrName}".`,
        );
      }
      const attrError = validateAttribute(attrName, rawValue);
      if (attrError !== null) return attrError;
      cursor = valEnd + 1;
    }

    if (!selfClosing) {
      stack.push({ tagName, localName: classified.localName });
      if (classified.localName === "style") {
        styleBuffers.push([]);
      }
    }

    pos = cursor;
  }

  if (!rootSeen || stack.length !== 0) {
    return fail(
      "SVG_INVALID_XML",
      "SVG document is missing a well-formed closed root <svg> element.",
    );
  }

  return Object.freeze({ ok: true });
}
