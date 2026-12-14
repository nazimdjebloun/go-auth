// Lint for every package: typescript-eslint's recommended rules, no `any`
// without a reason, and no import cycles. Formatting is left to the editor.
import js from "@eslint/js";
import { createTypeScriptImportResolver } from "eslint-import-resolver-typescript";
import { importX } from "eslint-plugin-import-x";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", "**/*.d.ts"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    plugins: { "import-x": importX },
    settings: {
      // How import-x reads the files an import leads to, to follow cycles.
      "import-x/extensions": [".ts", ".tsx", ".js", ".mjs"],
      "import-x/parsers": { "@typescript-eslint/parser": [".ts", ".tsx"] },
      "import-x/resolver-next": [createTypeScriptImportResolver({ project: "packages/*/tsconfig.json", noWarnOnMultipleProjects: true })],
    },
    rules: {
      // An `any` needs an eslint-disable comment that says why.
      "@typescript-eslint/no-explicit-any": "error",
      // `{}` is how the types spell "no feature flags" and "no override".
      "@typescript-eslint/no-empty-object-type": "off",
      // `_name` marks a value left out on purpose: `const { body: _body, ...rest } = spec`.
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_", ignoreRestSiblings: true },
      ],
      "import-x/no-cycle": "error",
    },
  },
  {
    // Tests feed invalid input on purpose, and type tests read members for their types.
    files: ["packages/*/test/**/*.{ts,tsx}"],
    rules: {
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unused-expressions": "off",
    },
  },
  {
    files: ["**/*.{js,mjs}"],
    languageOptions: { globals: { process: "readonly", console: "readonly" } },
  },
);
