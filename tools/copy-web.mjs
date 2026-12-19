// Copies the web app into www/, which Capacitor bundles inside the iPhone and Android apps.
// index.html stays the single source; never edit files in www/ by hand.
import { cpSync, rmSync, mkdirSync, existsSync } from 'node:fs';
const out = 'www';
rmSync(out, { recursive: true, force: true });
mkdirSync(out);
for (const f of ['index.html', 'hero.jpg', 'logo.png', 'icon.png', 'icon-192.png', 'icon-512.png', 'img']) {
  if (existsSync(f)) cpSync(f, `${out}/${f}`, { recursive: true });
}
console.log('Copied the web app to www/');
