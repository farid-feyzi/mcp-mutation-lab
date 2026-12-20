// eslint-plugin-security scanner CLI: eslint_scan.js <file.js> -> JSON findings
const path = require("path");
const fs = require("fs");
const { ESLint } = require("eslint");

async function main() {
  const target = path.resolve(process.argv[2]);
  const tmpdir = fs.mkdtempSync("/tmp/eslint_scan_");
  const dest = path.join(tmpdir, path.basename(target).replace(/\.ts$/, ".js"));
  fs.copyFileSync(target, dest);
  const plugin = require("eslint-plugin-security");
  const eslint = new ESLint({
    cwd: tmpdir,
    overrideConfigFile: true,
    overrideConfig: {
      languageOptions: {
        ecmaVersion: 2022,
        sourceType: "commonjs",
        globals: {
          require: "readonly", module: "writable", process: "readonly",
          console: "readonly", Buffer: "readonly", __dirname: "readonly",
          setTimeout: "readonly", global: "writable",
        },
      },
      plugins: { security: plugin },
      rules: Object.fromEntries(
        Object.keys(plugin.rules)
          .filter((n) => n !== "default")
          .map((n) => ["security/" + n, "warn"])
      ),
    },
  });
  const results = await eslint.lintFiles([dest]);
  const all = fs.readFileSync(dest, "utf8");
  const lines = all.split("\n");
  const out = [];
  for (const r of results) {
    for (const m of r.messages) {
      const lineText = (m.source || lines[m.line - 1] || "").trim();
      out.push({
        rule: m.ruleId,
        severity: m.severity === 2 ? "error" : "warning",
        line: m.line,
        function: "",
        message: (m.message + " | " + lineText).slice(0, 160),
      });
    }
  }
  process.stdout.write(JSON.stringify({ findings: out }));
  fs.rmSync(tmpdir, { recursive: true, force: true });
}
main().catch((e) => {
  process.stdout.write(JSON.stringify({ findings: [{ rule: "adapter-error", severity: "warning", line: 0, function: "", message: String(e).slice(0, 200) }] }));
});
