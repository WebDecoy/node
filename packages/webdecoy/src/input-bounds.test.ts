import { stripTrailingSlashes } from './path-utils';
import { base64urlDecode, base64urlEncode, timingSafeEqualStr } from './webcrypto';

test('only removes terminal slashes', () => {
  expect(stripTrailingSlashes('https://example.org/a//' + '/'.repeat(4096))).toBe('https://example.org/a');
  expect(stripTrailingSlashes('a//b')).toBe('a//b');
  expect(stripTrailingSlashes('/')).toBe('');
});

test('rejects malformed and oversized input while preserving ordinary tokens', () => {
  expect(base64urlDecode(base64urlEncode('hello 🌳'))).toBe('hello 🌳');
  expect(() => base64urlDecode('A'.repeat(65537))).toThrow('invalid_token');
  expect(timingSafeEqualStr({ length: 1 } as unknown as string, 'a')).toBe(false);
  expect(timingSafeEqualStr('a'.repeat(64), 'a'.repeat(64))).toBe(true);
  expect(timingSafeEqualStr('a'.repeat(64), 'b'.repeat(64))).toBe(false);
});
