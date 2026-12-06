const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../copyright.js'), 'utf8');

function evaluate(year, values) {
  const elements = values.map(textContent => ({ textContent }));
  const document = { querySelectorAll(selector) {
    assert.equal(selector, '[data-copyright-year]');
    return elements;
  } };
  const Date = class { getFullYear() { return year; } };
  vm.runInNewContext(source, { Date, document });
  return elements.map(element => element.textContent);
}

test('baseline stays visible in the starting year and with an older client clock', () => {
  assert.deepEqual(evaluate(2026, ['2026']), ['2026']);
  assert.deepEqual(evaluate(2025, ['2026']), ['2026']);
});

test('a later year expands all valid years but leaves non-years alone', () => {
  assert.deepEqual(evaluate(2029, ['2026', '2027', 'not a year']), ['2026–2029', '2027–2029', 'not a year']);
});
