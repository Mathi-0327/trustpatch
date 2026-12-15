import JSZip from 'jszip';
import { describe, expect, it } from 'vitest';
import { classifySkipReason, ingestFileList, ingestZipFile } from './projectIngestion';

describe('projectIngestion', () => {
  it('rejects path traversal and unsafe paths', () => {
    expect(classifySkipReason('../../evil.py')).toContain('unsafe');
    expect(classifySkipReason('.env')).toContain('Sensitive');
    expect(classifySkipReason('.env.example')).toBeNull();
  });

  it('filters node_modules, .env secrets, and unsafe paths from folders', async () => {
    const validFile = new File(['print("hi")'], 'app.py', { type: 'text/plain' });
    Object.defineProperty(validFile, 'webkitRelativePath', { value: 'myproj/src/app.py' });

    const envFile = new File(['SECRET=123'], '.env', { type: 'text/plain' });
    Object.defineProperty(envFile, 'webkitRelativePath', { value: 'myproj/.env' });

    const nmFile = new File(['module.exports = 1;'], 'index.js', { type: 'text/plain' });
    Object.defineProperty(nmFile, 'webkitRelativePath', {
      value: 'myproj/node_modules/pkg/index.js',
    });

    const res = await ingestFileList([validFile, envFile, nmFile], []);
    expect(res.projectName).toBe('myproj');
    expect(res.files).toHaveLength(1);
    expect(res.files[0].relativePath).toBe('myproj/src/app.py');
    expect(res.files[0].language).toBe('python');
    expect(res.skipped).toHaveLength(2);
    expect(res.skipped.some((s) => s.reason.includes('.env'))).toBe(true);
    expect(res.skipped.some((s) => s.reason.includes('Ignored'))).toBe(true);
  });

  it('safely unpacks .zip archives while filtering dependencies, binaries, and keys', async () => {
    const zip = new JSZip();
    zip.file('backend/main.py', 'def f(x):\n    return eval(x)\n');
    zip.file('node_modules/bad/index.js', 'console.log(1);');
    zip.file('keys/private.pem', '-----BEGIN PRIVATE KEY-----');
    zip.file('logo.png', new Uint8Array([137, 80, 78, 71, 0, 1]));

    const buf = await zip.generateAsync({ type: 'arraybuffer' });
    const zipFile = new File([buf], 'demo_repo.zip', { type: 'application/zip' });

    const res = await ingestZipFile(zipFile, []);
    expect(res.projectName).toBe('demo_repo');
    expect(res.sourceType).toBe('zip');
    expect(res.files).toHaveLength(1);
    expect(res.files[0].relativePath).toBe('backend/main.py');
    expect(res.files[0].language).toBe('python');
    expect(res.skipped).toHaveLength(3);
  });
});
