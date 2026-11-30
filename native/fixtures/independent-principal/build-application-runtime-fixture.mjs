import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here=path.dirname(fileURLToPath(import.meta.url));
const root=path.resolve(here,'../../..');
const {build}=createRequire(path.join(root,'apps/desktop/package.json'))('esbuild');
await build({absWorkingDir:root,entryPoints:[path.join(here,'application-runtime-fixture.ts')],bundle:true,platform:'node',format:'esm',target:'node24',conditions:['development'],outfile:path.join(here,'out','application-runtime-fixture.mjs'),banner:{js:"import { createRequire as __lnwjudCreateRequire } from 'node:module'; const require = __lnwjudCreateRequire(import.meta.url);"}});
