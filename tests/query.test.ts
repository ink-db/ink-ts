import assert from "node:assert/strict";
import test from "node:test";
import { InkError } from "../src/errors.js";
import { bindParameters, parseAppend, parseQueryFile } from "../src/query.js";

test("parses nested named query blocks", () => {
  assert.deepEqual(
    parseQueryFile(
      '-- #{ sales\n-- # { list\nREAD FROM "sales" WHERE amount >= :minimum\n-- # }\n-- #}\n',
    ),
    { "sales.list": 'READ FROM "sales" WHERE amount >= :minimum' },
  );
});

test("binds JSON values without changing quoted text", () => {
  assert.equal(
    bindParameters(
      'READ FROM "sales" WHERE label = ":ignored" AND amount >= :minimum',
      { minimum: 4.5 },
    ),
    'READ FROM "sales" WHERE label = ":ignored" AND amount >= 4.5',
  );
  assert.throws(() => bindParameters("READ FROM t WHERE amount = :amount"), InkError);
  assert.throws(() => bindParameters("READ FROM t", { unexpected: true }), InkError);
});

test("parses append payloads containing nested JSON", () => {
  assert.deepEqual(
    parseAppend('APPEND TO "sáles" {"customer":"Acme","meta":{"source":"web"}}'),
    { table: "sáles", data: { customer: "Acme", meta: { source: "web" } } },
  );
});

test("rejects duplicate and unclosed query blocks", () => {
  assert.throws(
    () =>
      parseQueryFile(
        '-- #{ q\nREAD FROM "sales"\n-- #}\n-- #{ q\nREAD FROM "orders"\n-- #}\n',
      ),
    InkError,
  );
  assert.throws(() => parseQueryFile('-- #{ q\nREAD FROM "sales"\n'), InkError);
});
