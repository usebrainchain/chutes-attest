#!/usr/bin/env bash
# Uses the package as someone who installs it would: packs it, installs the tarball into an empty project, imports it as
# ESM, requires it as CommonJS, reads its package.json, and type-checks a TypeScript consumer under nodenext with
# skipLibCheck off for each TypeScript and @types/node pair given, or the pair this repository builds with.
# usage: scripts/consumer.sh [typescript@types-node ...], such as scripts/consumer.sh 5.4.5@22.0.0 5.9.3@22.20.1
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tarball=$(cd "$root" && npm pack --silent --pack-destination "$work")
cd "$work"
printf '{ "private": true, "type": "module" }\n' > package.json
npm install --no-audit --no-fund --silent "./$tarball"
node --input-type=module -e "import * as attest from '@brainchain/chutes-attest'; if (typeof attest.checkInstance !== 'function') throw new Error('no checkInstance'); console.log('esm import:', Object.keys(attest).length, 'exports')"
node --no-warnings -e "const attest = require('@brainchain/chutes-attest'); if (typeof attest.call !== 'function') throw new Error('no call'); console.log('cjs require:', Object.keys(attest).length, 'exports')"
node -e "console.log('package.json:', require('@brainchain/chutes-attest/package.json').version)"
cp "$root/scripts/consumer.ts" consumer.ts
printf '{ "compilerOptions": { "strict": true, "noEmit": true, "skipLibCheck": false, "types": ["node"], "target": "ES2022", "lib": ["ES2022"], "module": "nodenext" }, "files": ["consumer.ts"] }\n' > tsconfig.json
for pair in "${@:-5.9.3@22.20.1}"; do
  npm install --no-audit --no-fund --silent --no-save "typescript@${pair%@*}" "@types/node@${pair#*@}"
  ./node_modules/.bin/tsc -p tsconfig.json
  echo "types: typescript ${pair%@*}, @types/node ${pair#*@}: ok"
done
