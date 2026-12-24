import { describe, expect, it } from "vitest";
import {
  encodeSchema,
  inspectSchema,
  validateSchemaValue,
  type BundleType,
} from "../src/index.js";

const RFC3339_TIMESTAMP_PATTERN =
  "^\\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])[Tt](?:[01]\\d|2[0-3]):[0-5]\\d:[0-5]\\d(?:\\.\\d+)?(?:[Zz]|[+-](?:[01]\\d|2[0-3]):[0-5]\\d)$";

const timestampSchemaType: BundleType = {
  contentType: "application/json",
  schema: {
    type: "object",
    additionalProperties: false,
    required: ["timestamp"],
    properties: {
      timestamp: {
        type: "string",
        format: "date-time",
        pattern: RFC3339_TIMESTAMP_PATTERN,
      },
    },
  },
};

const formatOnlyTimestampType: BundleType = {
  contentType: "application/json",
  schema: {
    type: "object",
    additionalProperties: false,
    required: ["timestamp"],
    properties: {
      timestamp: {
        type: "string",
        format: "date-time",
      },
    },
  },
};

describe("RFC 3339 timestamp calendar validation", { tags: ["unit"] }, () => {
  it("validates Gregorian calendar dates for the exact RFC 3339 timestamp pattern", () => {
    const defs = inspectSchema(timestampSchemaType.schema);

    for (const ts of [
      "2026-12-17T07:03:23.925Z",
      "2026-12-11T00:00:00Z",
      "2026-12-17t15:03:23+08:00",
      "2026-12-17T15:03:23.123456-05:30",
      "2026-02-28T23:59:59.123456+23:59",
      "2024-02-29T00:00:00Z",
      "2000-02-29t00:00:00z",
    ]) {
      expect(() => {
        validateSchemaValue(
          defs,
          { timestamp: ts },
          { depth: 64, charge() {} },
        );
      }).not.toThrow();
    }

    for (const badTs of [
      "not-a-date",
      "2026-13-01T00:00:00Z",
      "2026-12-17 00:00:00Z",
      "2026-12-17",
      "2026-12-17T25:00:00Z",
      "2026-12-17T00:00:00",
      "2026-02-31T00:00:00Z",
      "2026-02-29T00:00:00Z",
      "2026-04-31T00:00:00Z",
      "1900-02-29T00:00:00Z",
    ]) {
      expect(() => {
        validateSchemaValue(
          defs,
          { timestamp: badTs },
          { depth: 64, charge() {} },
        );
      }).toThrow();
    }
  });

  it("keeps format: date-time alone as a non-asserting annotation", () => {
    const defs = inspectSchema(formatOnlyTimestampType.schema);
    expect(() => {
      validateSchemaValue(
        defs,
        { timestamp: "2026-02-31T00:00:00Z" },
        { depth: 64, charge() {} },
      );
    }).not.toThrow();
    expect(() => {
      validateSchemaValue(
        defs,
        { timestamp: "not-a-date" },
        { depth: 64, charge() {} },
      );
    }).not.toThrow();
  });

  it("preserves canonical encodeSchema CIDs for historical JSON fixtures", async () => {
    const cidField = { type: "string", minLength: 1, maxLength: 128 } as const;
    const patternedFixture: BundleType = {
      contentType: "application/json",
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["value", "timestamp"],
        properties: {
          value: cidField,
          previous: cidField,
          timestamp: {
            type: "string",
            format: "date-time",
            pattern: RFC3339_TIMESTAMP_PATTERN,
          },
        },
      },
    };
    const legacyFixture: BundleType = {
      contentType: "application/json",
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["value", "timestamp"],
        properties: {
          value: cidField,
          previous: cidField,
          timestamp: { type: "string", format: "date-time" },
        },
      },
    };

    const encodedPatterned = await encodeSchema(patternedFixture);
    const encodedLegacy = await encodeSchema(legacyFixture);
    expect(encodedPatterned.cid.toString()).toBe(
      "bafyreiblyd2d7j67bvqkp6lj55xd4c64zbs5otzwh2chjc4mvdmlxpcrny",
    );
    expect(encodedLegacy.cid.toString()).toBe(
      "bafyreifjw4rlz37d5zlamblaegtnla4x2vxh6xzso2mhdiuejovax5ni7e",
    );
    expect(encodedPatterned.cid.toString()).not.toBe(
      encodedLegacy.cid.toString(),
    );
  });
});
