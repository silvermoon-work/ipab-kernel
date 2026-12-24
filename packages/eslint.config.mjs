import eslint from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

const INNER_TS_FILES = [
  "app-protocol/**/*.{ts,tsx}",
  "bundle/**/*.{ts,tsx}",
  "bundle-builder/**/*.{ts,tsx}",
];
const INNER_JS_FILES = [
  "eslint.config.mjs",
  "prettier.config.mjs",
  "vitest.config.mjs",
  "scripts/**/*.mjs",
];

export default tseslint.config(
  {
    ignores: [
      "**/node_modules/**",
      "**/dist/**",
      "**/coverage/**",
      ".cache/**",
      "kernel/**",
      "kernel-client/**",
      "kernel-*/**",
    ],
  },
  {
    ...eslint.configs.recommended,
    files: [...INNER_TS_FILES, ...INNER_JS_FILES],
  },
  ...tseslint.configs.recommendedTypeChecked.map((config) => ({
    ...config,
    files: INNER_TS_FILES,
  })),
  {
    files: INNER_TS_FILES,
    languageOptions: {
      globals: globals.node,
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/consistent-type-imports": "error",
      "@typescript-eslint/no-confusing-void-expression": "error",
      "@typescript-eslint/no-unnecessary-condition": "error",
      "@typescript-eslint/only-throw-error": "error",
    },
  },
  {
    files: INNER_JS_FILES,
    languageOptions: {
      globals: globals.node,
    },
  },
);
