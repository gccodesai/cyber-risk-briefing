import assert from "node:assert/strict";
import test from "node:test";
import { parseRepo } from "../site/request.js";

test("repo names and addresses", () => {
  for (const [text, want] of [["pallets/flask", "pallets/flask"], [" https://github.com/pallets/flask ", "pallets/flask"], ["github.com/pallets/flask.git", "pallets/flask"],
    ["https://github.com/pallets/flask/tree/main/src?x=1#y", "pallets/flask"], ["http://www.github.com/a/b/", "a/b"],
    ["flask", null], ["", null], ["a/b/c", null], ["https://evil.example/a/b", null], ["a/..", null], ["a/<script>", null]]) {
    assert.equal(parseRepo(text), want, text);
  }
});
