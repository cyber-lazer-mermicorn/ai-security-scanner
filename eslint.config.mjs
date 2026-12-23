import tsParser from '@typescript-eslint/parser';
export default [
  { ignores: ['node_modules/**', '.next/**'] },
  {
    files: ['**/*.ts', '**/*.tsx'],
    languageOptions: { parser: tsParser },
  },
];
