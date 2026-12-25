import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from '../build.mjs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const page = read('index.html');

test('index.html is what build.mjs makes from src/', () => {
  assert.ok(page === build(), 'index.html is stale: run node build.mjs');
});

test('the policy allows exactly the inline script and nothing from outside', () => {
  const scripts = [...page.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\b[^>]*>/gi)];
  assert.equal(scripts.length, 1);
  const hash = createHash('sha256').update(scripts[0][1]).digest('base64');
  const policy = /http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(page)[1];
  assert.equal(policy, `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`);
});

test('no resource comes from the network, and nothing is stored', () => {
  assert.doesNotMatch(page, /https?:\/\//);
  assert.doesNotMatch(page, /\b(src|href)\s*=\s*["'](?!data:)/);
  assert.doesNotMatch(page, /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket/);
});

test('config text has no way into the DOM as markup', () => {
  for (const name of readdirSync(new URL('../src/', import.meta.url))) {
    assert.doesNotMatch(read(`src/${name}`), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|\beval\(/, name);
  }
});
