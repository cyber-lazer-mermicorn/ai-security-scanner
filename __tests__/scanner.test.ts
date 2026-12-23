import { scanApiKeys, scanPII, scanSQLInjection, scanXSS } from '../lib/scanner';

describe('scanApiKeys', () => {
  it('detects OpenAI key', () => {
    const r = scanApiKeys('key sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEF0123456789');
    expect(r.safe).toBe(false);
    expect(r.findings.some(f => f.type === 'OpenAI')).toBe(true);
  });
  it('clean text is safe', () => {
    const r = scanApiKeys('no secrets here');
    expect(r.safe).toBe(true);
    expect(r.findings).toHaveLength(0);
  });
});

describe('scanPII', () => {
  it('detects email', () => {
    const r = scanPII('contact a@b.com');
    expect(r.safe).toBe(false);
    expect(r.findings.some(f => f.type === 'Email')).toBe(true);
  });
});

describe('scanSQLInjection', () => {
  it('detects UNION SELECT', () => {
    const r = scanSQLInjection("1 UNION SELECT password FROM users");
    expect(r.safe).toBe(false);
    expect(r.riskScore).toBeGreaterThan(0);
  });
  it('clean input is safe', () => {
    const r = scanSQLInjection('hello world');
    expect(r.safe).toBe(true);
  });
});

describe('scanXSS', () => {
  it('detects script tag', () => {
    const r = scanXSS('<script>alert(1)</script>');
    expect(r.safe).toBe(false);
  });
  it('clean input is safe', () => {
    const r = scanXSS('hello');
    expect(r.safe).toBe(true);
  });
});
