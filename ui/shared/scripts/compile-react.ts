// Runs the React Compiler over tsc's output, then the automatic JSX transform.
// A product compiles its own source but never node_modules, so a package that
// ships plain tsc output loses the memoisation the in-tree copies had:
// useActionError's callbacks changed identity every render and re-ran the
// effects that depend on them. tsconfig.build.json preserves JSX because the
// compiler reads a ref passed to an element as safe and one passed to jsx() as
// a render-time read. Target 19 needs no runtime package. The options match
// what the products' reactCompilerPreset uses, so the package memoises exactly
// what the in-tree copies did.
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { transformSync } from '@babel/core';

const dist = 'dist';

for (const name of readdirSync(dist, { recursive: true, encoding: 'utf8' })) {
  if (!/\.jsx?$/.test(name)) continue;
  const file = join(dist, name);
  const result = transformSync(readFileSync(file, 'utf8'), {
    filename: file,
    babelrc: false,
    configFile: false,
    plugins: [
      ['babel-plugin-react-compiler', { target: '19' }],
      ['@babel/plugin-transform-react-jsx', { runtime: 'automatic' }],
    ],
  });
  if (!result?.code) throw new Error(`React Compiler produced no output for ${file}`);
  writeFileSync(file.replace(/\.jsx$/, '.js'), `${result.code}\n`);
  if (file.endsWith('.jsx')) rmSync(file);
}
