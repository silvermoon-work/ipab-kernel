import { describe, expect, it } from "vitest";
import { validateSafeStaticSvg } from "../src/index.js";

const encode = (value: string) => new TextEncoder().encode(value);

describe("SVG validator security regressions", { tags: ["unit"] }, () => {
  it("rejects external and data URIs in custom-prefixed XLink href attributes while allowing #id fragments", () => {
    const unsafeSamples = [
      '<svg xmlns="http://www.w3.org/2000/svg" xmlns:x="http://www.w3.org/1999/xlink"><use x:href="https://evil.example/payload.svg#id"/></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg" xmlns:foo="http://www.w3.org/1999/xlink"><use foo:href="data:image/svg+xml;base64,PHN2Zy8+"/></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg" xmlns:x="http://www.w3.org/1999/xlink"><use X:HREF="javascript:alert(1)"/></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><use a:b:href="https://evil.example/payload.svg#id"/></svg>',
    ];

    for (const sample of unsafeSamples) {
      const result = validateSafeStaticSvg(encode(sample));
      expect(result.ok, sample).toBe(false);
      if (!result.ok) {
        expect(result.code, sample).toBe("SVG_UNSAFE_URI");
      }
    }

    const safePrefixedHref =
      '<svg xmlns="http://www.w3.org/2000/svg" xmlns:x="http://www.w3.org/1999/xlink"><defs><rect id="box" width="10" height="10"/></defs><use x:href="#box"/></svg>';
    expect(validateSafeStaticSvg(encode(safePrefixedHref))).toEqual({
      ok: true,
    });
  });

  it("validates namespaced style attributes with SVG_UNSAFE_STYLE", () => {
    const unsafePrefixedStyle =
      '<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg"><rect svg:style="fill: url(https://evil.example/x)"/></svg>';
    const result = validateSafeStaticSvg(encode(unsafePrefixedStyle));
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("SVG_UNSAFE_STYLE");
    }
  });

  it("rejects unsafe CSS in <style> even when nested <style> elements are present", () => {
    const unsafeSamples = [
      '<svg xmlns="http://www.w3.org/2000/svg"><style>@import url("https://evil.example/a.css");<style></style></style></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><style><style></style>@import url("https://evil.example/a.css");</style></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><style><style></style>.a { fill: url(https://evil.example/tracker.svg); }</style></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><style>@im<style></style>port url("https://evil.example/a.css");</style></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><style><style>@import url("https://evil.example/a.css");</style></style></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><style><style></style><![CDATA[@import url("https://evil.example/a.css");]]></style></svg>',
    ];

    for (const sample of unsafeSamples) {
      const result = validateSafeStaticSvg(encode(sample));
      expect(result.ok, sample).toBe(false);
      if (!result.ok) {
        expect(result.code, sample).toBe("SVG_UNSAFE_STYLE");
      }
    }

    const safeNestedStyle =
      '<svg xmlns="http://www.w3.org/2000/svg"><style>.outer { fill: url(#g1); }<style>.inner { stroke: #333; }</style></style><defs><linearGradient id="g1"/></defs></svg>';
    expect(validateSafeStaticSvg(encode(safeNestedStyle))).toEqual({
      ok: true,
    });
  });
});
