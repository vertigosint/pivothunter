// @ts-check
import js from "@eslint/js";
import prettier from "eslint-config-prettier";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "node_modules", "eslint.config.js"] },
  {
    files: ["**/*.{ts,tsx}"],
    extends: [js.configs.recommended, ...tseslint.configs.recommendedTypeChecked],
    languageOptions: {
      ecmaVersion: 2023,
      globals: globals.browser,
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      "react-hooks": reactHooks,
      "react-refresh": reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "react-refresh/only-export-components": ["warn", { allowConstantExport: true }],
      // Spec §9.4: untrusted strings are rendered as text. Raw HTML must go through a
      // reviewed, DOMPurify-sanitised component, so ban the escape hatch everywhere else.
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message:
            "Render untrusted data as text; sanitised HTML only via the dedicated component.",
        },
      ],
      "no-restricted-properties": [
        "error",
        { property: "innerHTML", message: "Use textContent or React rendering." },
        { property: "outerHTML", message: "Use textContent or React rendering." },
      ],
      "no-eval": "error",
      "no-implied-eval": "error",
    },
  },
  prettier,
);
