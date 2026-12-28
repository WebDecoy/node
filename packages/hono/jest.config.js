/** @type {import('ts-jest').JestConfigWithTsJest} */
module.exports = {
  // Hono 5 ships ESM. Compile it alongside the TypeScript tests for Jest's CommonJS runtime.
  transform: {
    '^.+\\.[tj]s$': ['ts-jest', { tsconfig: { allowJs: true } }],
  },
  transformIgnorePatterns: ['/node_modules/(?!hono/)'],
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  testMatch: ['**/*.test.ts'],
  collectCoverageFrom: ['src/**/*.ts', '!src/**/*.test.ts'],
};
