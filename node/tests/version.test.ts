import { readFileSync } from "node:fs";
import { join } from "node:path";
import { VERSION } from "../src/version";

it("reports the published package version", () => {
  const pkg = JSON.parse(readFileSync(join(__dirname, "..", "package.json"), "utf8"));
  expect(VERSION).toBe(pkg.version);
});
