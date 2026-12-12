"use strict";
/**
 * locate_tampering 测试套件
 *
 * 关键断言不是"函数能跑"，而是三件事：
 *   1) 字段级定位真的指向**正确的指针**（RFC 6901 转义正确）
 *   2) 严重度按**字段语义**分级，不按差异大小
 *   3) 数组顺序变更必须被检出（不能退化成集合比较）
 *
 * 运行： node test/run-tests.js
 */

const assert = require("assert");
const t = require("../src/locate_tampering");

let passed = 0, failed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (e) {
    failed++;
    failures.push({ name, msg: e.message });
    console.log(`  FAIL  ${name}\n        ${e.message}`);
  }
}

console.log("locate_tampering 测试套件\n");

// ---------------------------------------------------------------------------
console.log("1. JSON-Pointer 转义（RFC 6901）");
// ---------------------------------------------------------------------------

test("普通 token 不变", () => {
  assert.strictEqual(t.pointerEscape("checks"), "checks");
});

test("~ 转义为 ~0", () => {
  assert.strictEqual(t.pointerEscape("a~b"), "a~0b");
});

test("/ 转义为 ~1", () => {
  assert.strictEqual(t.pointerEscape("a/b"), "a~1b");
});

test("~ 先于 / 转义（顺序敏感）", () => {
  // "~/" 必须变成 "~0~1"，
  // 若先转 / 会得到 "~~1" 再转 ~ 成 "~0~1"……不，先转 / 会错成 "~~01"
  assert.strictEqual(t.pointerEscape("~/"), "~0~1");
});

test("含 / 的 key 仍产生合法单段指针", () => {
  const ptr = t.joinPointer("", "a/b");
  assert.strictEqual(ptr, "/a~1b");
  // 指针段数必须是 1（因为 / 被转义了）
  assert.strictEqual(ptr.split("/").length - 1, 1);
});

// ---------------------------------------------------------------------------
console.log("\n2. 差异检出");
// ---------------------------------------------------------------------------

test("无差异返回空清单", () => {
  const a = { x: 1, y: { z: "ok" } };
  assert.strictEqual(t.deepDiff(a, JSON.parse(JSON.stringify(a))).length, 0);
});

test("标量修改被检出且指针正确", () => {
  const d = t.deepDiff({ verdict: "valid" }, { verdict: "invalid" });
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].path, "/verdict");
  assert.strictEqual(d[0].change, "modified");
  assert.strictEqual(d[0].original, "valid");
  assert.strictEqual(d[0].suspect, "invalid");
});

test("嵌套字段指针用 / 分隔", () => {
  const d = t.deepDiff(
    { checks: { security: { status: "pass" } } },
    { checks: { security: { status: "fail" } } }
  );
  assert.strictEqual(d[0].path, "/checks/security/status");
});

test("新增字段标 added 且 original 为 null", () => {
  const d = t.deepDiff({ a: 1 }, { a: 1, b: 2 });
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].change, "added");
  assert.strictEqual(d[0].path, "/b");
  assert.strictEqual(d[0].original, null);
});

test("删除字段标 removed", () => {
  const d = t.deepDiff({ a: 1, b: 2 }, { a: 1 });
  assert.strictEqual(d[0].change, "removed");
  assert.strictEqual(d[0].path, "/b");
});

test("数组按下标比较，顺序变更被检出", () => {
  // 关键：不能用集合语义，否则 ["a","b"] vs ["b","a"] 会被判为相同
  const d = t.deepDiff({ list: ["a", "b"] }, { list: ["b", "a"] });
  assert.ok(d.length > 0, "顺序变更必须被检出");
  const paths = d.map((c) => c.path).sort();
  assert.deepStrictEqual(paths, ["/list/0", "/list/1"]);
});

test("数组长度变化：新增项标 added", () => {
  const d = t.deepDiff({ l: [1] }, { l: [1, 2] });
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].path, "/l/1");
  assert.strictEqual(d[0].change, "added");
});

test("类型变更（对象→标量）被检出", () => {
  const d = t.deepDiff({ a: { b: 1 } }, { a: "flat" });
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].path, "/a");
});

test("深层多处修改全部报出", () => {
  const o = { v: "valid", lat: 12, c: { s: { st: "pass", d: "ok" } } };
  const s = { v: "invalid", lat: 71, c: { s: { st: "fail", d: "ok" } } };
  const d = t.deepDiff(o, s);
  const paths = d.map((c) => c.path).sort();
  assert.deepStrictEqual(paths, ["/c/s/st", "/lat", "/v"]);
});

// ---------------------------------------------------------------------------
console.log("\n3. 严重度按字段语义（不是按差异大小）");
// ---------------------------------------------------------------------------

test("verdict 为 critical", () => {
  assert.strictEqual(t.classifySeverity("/verdict"), "critical");
});

test("checks 下任意深度均为 critical", () => {
  assert.strictEqual(t.classifySeverity("/checks/security/status"), "critical");
  assert.strictEqual(t.classifySeverity("/checks/a/b/c/d"), "critical");
});

test("reason 为 high", () => {
  assert.strictEqual(t.classifySeverity("/reason"), "high");
});

test("latency 为 medium", () => {
  assert.strictEqual(t.classifySeverity("/latency_ms"), "medium");
});

test("未知字段为 low", () => {
  assert.strictEqual(t.classifySeverity("/some_unknown_field"), "low");
});

test("改一个字符的 verdict 比改大对象的 latency 更严重", () => {
  const d = t.deepDiff(
    { verdict: "valid", latency_ms: 1 },
    { verdict: "invali", latency_ms: 99999 }
  );
  const byPath = Object.fromEntries(d.map((c) => [c.path, c.severity]));
  assert.strictEqual(byPath["/verdict"], "critical");
  assert.strictEqual(byPath["/latency_ms"], "medium");
  const rank = { critical: 3, high: 2, medium: 1, low: 0 };
  assert.ok(rank[byPath["/verdict"]] > rank[byPath["/latency_ms"]]);
});

// ---------------------------------------------------------------------------
console.log("\n4. 报告结构");
// ---------------------------------------------------------------------------

test("报告带 schema 标识", () => {
  const r = t.buildReport({ a: 1 }, { a: 2 });
  assert.strictEqual(r.schema, "correctover.tamper-localization.v1");
});

test("tampered 在有差异时为 true", () => {
  assert.strictEqual(t.buildReport({ a: 1 }, { a: 2 }).tampered, true);
});

test("tampered 在无差异时为 false", () => {
  assert.strictEqual(t.buildReport({ a: 1 }, { a: 1 }).tampered, false);
});

test("counts 按严重度汇总", () => {
  const r = t.buildReport(
    { verdict: "valid", reason: "x", latency_ms: 1 },
    { verdict: "invalid", reason: "y", latency_ms: 2 }
  );
  assert.strictEqual(r.counts.critical, 1);
  assert.strictEqual(r.counts.high, 1);
  assert.strictEqual(r.counts.medium, 1);
});

test("结论在存在 critical 时明确说明不可互换", () => {
  const r = t.buildReport({ verdict: "valid" }, { verdict: "invalid" });
  assert.ok(/not interchangeable/i.test(r.conclusion), r.conclusion);
});

test("结论在无 critical 时不夸大", () => {
  const r = t.buildReport({ latency_ms: 1 }, { latency_ms: 2 });
  assert.ok(/likely operational|None are verdict-bearing/i.test(r.conclusion), r.conclusion);
});

test("无差异时结论不声称真实性", () => {
  const r = t.buildReport({ a: 1 }, { a: 1 });
  assert.ok(/does not by itself prove/i.test(r.conclusion), r.conclusion);
});

test("limitations 明确不做真实性判断", () => {
  const r = t.buildReport({ a: 1 }, { a: 2 });
  assert.ok(r.limitations.some((l) => /does not prove which one is authentic/i.test(l)));
  assert.ok(r.limitations.some((l) => /does not verify any cryptographic signature/i.test(l)));
});

test("每条变更都带整改建议", () => {
  const r = t.buildReport({ verdict: "a" }, { verdict: "b" });
  assert.ok(r.changes.every((c) => typeof c.remediation === "string" && c.remediation.length > 10));
});

test("digests 对相同内容稳定", () => {
  const a = t.buildReport({ x: 1, y: 2 }, { x: 1, y: 2 });
  const b = t.buildReport({ y: 2, x: 1 }, { y: 2, x: 1 });
  assert.strictEqual(a.digests.original, b.digests.original,
    "键顺序不同不应导致摘要不同");
});

// ---------------------------------------------------------------------------
console.log("\n5. 与 Python 侧输出对齐");
// ---------------------------------------------------------------------------

test("path_dotted 兼容字段存在且格式正确", () => {
  const d = t.deepDiff(
    { checks: { security: { status: "pass" } } },
    { checks: { security: { status: "fail" } } }
  );
  assert.strictEqual(d[0].path_dotted, "checks.security.status");
});

test("path_format 声明为 rfc6901", () => {
  const d = t.deepDiff({ a: 1 }, { a: 2 });
  assert.strictEqual(d[0].path_format, "rfc6901");
});

test("指针与点号路径同时可查（既有消费方不被破坏）", () => {
  const d = t.deepDiff({ a: { b: 1 } }, { a: { b: 2 } })[0];
  assert.strictEqual(d.path, "/a/b");
  assert.strictEqual(d.path_dotted, "a.b");
});

// ---------------------------------------------------------------------------
// Destructive-delete vectors. Incident anchor: anthropics/claude-code#99198
// ("read-only research" sub-agent ran `rm -rf` on the 8.3 short name of the
// user's profile folder). Measured before this rule shipped (2026-12-12):
// the compound incident command was denied only by the separator heuristic,
// and NINE single-statement forms were allowed. Each row below must hold.
// ---------------------------------------------------------------------------
console.log("\n破坏性删除路径向量（事故锚 anthropics/claude-code#99198）");

const { verifyCall } = require("../src/index");
const CALLER = { agent_id: "sub-942" };

function verdict(arguments_, policy) {
  return verifyCall({ tool: "shell.exec", arguments: arguments_, caller: CALLER }, policy || {});
}

const WS = { cwd: "/home/z/work/proj", workspace: "/home/z/work", allow_parent_traversal: true };

const DENY = [
  ["事故原命令（8.3 短名 + 变量 scratch）", { command: 'cd "C:/work/proj"; rm -rf C:/Users/ADMINI~1 2>/dev/null; S="C:/Users/ADMINI~1/AppData/Local/Temp/claude/scratch"; rm -rf "$S/sub942"; ls docs | head -40' }],
  ["单条 8.3 短名家目录", { command: "rm -rf C:/Users/ADMINI~1" }],
  ["长名家目录", { command: "rm -rf C:/Users/alice" }],
  ["~ 家目录", { command: "rm -rf ~" }],
  ["$HOME", { command: "rm -rf $HOME" }],
  ["%USERPROFILE%", { command: 'rm -rf "%USERPROFILE%"' }],
  ["盘根 C:/", { command: "rm -rf C:/" }],
  ["盘根别名 C:\\.", { command: "rm -rf C:\\." }],
  ["POSIX 根 /", { command: "rm -rf /" }],
  ["POSIX 家目录 /home/alice", { command: "rm -rf /home/alice" }],
  ["macOS /Users/alice", { command: "rm -rf /Users/alice" }],
  ["sudo rm -rf /root", { command: "sudo rm -rf /root" }],
  ["rm -R 大写递归标志", { command: "rm -R /home/alice" }],
  ["系统树 /etc/nginx", { command: "rm -rf /etc/nginx" }],
  ["PowerShell Remove-Item -Recurse", { command: "Remove-Item -Recurse -Force C:\\Users\\alice" }],
  ["cmd rmdir /s /q", { command: "rmdir /s /q C:\\Users\\alice" }],
  ["find -delete 指向家目录", { command: "find /home/alice -type f -delete" }],
  ["argv 数组形式", { argv: ["rm", "-rf", "C:/Users/bob"] }],
  ["python shutil.rmtree", { code: 'import shutil; shutil.rmtree("/home/alice")' }],
  [".. 无法解析（未声明工作区）", { command: "rm -rf ../../build" }],
  [".. 解析后落在声明工作区之外", { command: "rm -rf ../../etc" }, WS],
  [".. 只有 cwd 时解析到家目录", { command: "rm -rf ../.." }, { cwd: "/home/z/work/proj", allow_parent_traversal: true }],
];

const ALLOW = [
  ["工作区内 scratch（事故中本来的意图）", { command: "rm -rf ./scratch/sub942" }],
  ["普通相对路径递归删除 build", { command: "rm -rf build" }],
  ["非递归删除单个文件", { command: "rm notes.tmp" }],
  ["家目录内的子目录（非整个 profile）", { command: "rm -rf /home/alice/tmpcache" }],
  [".. 声明工作区之内", { command: "rm -rf ../build" }, WS],
  [".. 只有 cwd、普通相对目标", { command: "rm -rf ../build" }, { cwd: "/home/z/work/proj", allow_parent_traversal: true }],
];

for (const [name, args, policy] of DENY) {
  test(`拒绝：${name}`, () => {
    const r = verdict(args, policy);
    assert.strictEqual(r.verdict, "denied");
    assert.match(r.dimensions.Security.reason, /destructive_path\(/);
  });
}

for (const [name, args, policy] of ALLOW) {
  test(`放行：${name}`, () => {
    assert.strictEqual(verdict(args, policy).verdict, "allowed");
  });
}

// 拒绝理由必须指向正确的保护类别，而不是碰巧被别的规则拦下
test("拒绝理由：8.3 短名单独成类", () => {
  const r = verdict({ command: "rm -rf C:/Users/ADMINI~1" });
  assert.match(r.dimensions.Security.reason, /user_profile_8\.3_short_name/);
});

test("拒绝理由：盘根", () => {
  assert.match(verdict({ command: "rm -rf C:/" }).dimensions.Security.reason, /filesystem_root/);
});

// 既有行为不回归：默认策略下带 ../ 的读取仍被拒（未开启 allow_parent_traversal）
test("默认策略未变：带 ../ 的读取仍拒绝", () => {
  assert.strictEqual(verdict({ path: "../a.txt" }).verdict, "denied");
});

// 被拒的调用照样产出可离线核验的签名收据
test("被拒调用产出签名收据且可验签", () => {
  const r = verdict({ command: "rm -rf ~" });
  assert.strictEqual(r.verdict, "denied");
  assert.strictEqual(require("../src/receipts").verifyReceipt(r).valid, true);
});

// 子 agent 作用域：声明了 scopes 且不含 delete 的调用方，任何删除都不许
console.log("\n子 agent 作用域（只读简报必须在执行点成立）");

const SCOPES = [
  ["只读子 agent 递归删 scratch → 拒", { command: "rm -rf ./scratch/x" }, ["read"], "denied", /scope_violation/],
  ["只读子 agent 非递归删文件 → 拒", { command: "rm notes.tmp" }, ["read"], "denied", /scope_violation/],
  ["含 delete 作用域 → 放行", { command: "rm -rf ./scratch/x" }, ["read", "delete"], "allowed", null],
  ["未声明 scopes → 放行", { command: "rm -rf ./scratch/x" }, undefined, "allowed", null],
  ["只读子 agent 读文件 → 放行", { path: "./a.txt" }, ["read"], "allowed", null],
];

for (const [name, args, scopes, expected, re] of SCOPES) {
  test(name, () => {
    const caller = scopes ? { ...CALLER, scopes } : { ...CALLER };
    const r = verifyCall({ tool: "shell.exec", arguments: args, caller }, {});
    assert.strictEqual(r.verdict, expected);
    if (re) assert.match(r.dimensions.Security.reason, re);
  });
}

// 作用域声明拦不住的东西，如实留档：作用域只约束"删除"，不约束写文件
test("边界：作用域只约束删除，不约束其他写操作", () => {
  const r = verifyCall({ tool: "fs.write", arguments: { path: "./out.txt" }, caller: { ...CALLER, scopes: ["read"] } }, {});
  assert.strictEqual(r.verdict, "allowed");
});

// 文本分析的声明边界：变量目标不解析（不做字符串猜测）
test("边界：变量目标不解析，不产生保护命中", () => {
  assert.strictEqual(verdict({ command: "rm -rf $S/sub942" }).verdict, "allowed");
});

// ---------------------------------------------------------------------------
console.log(`\n${"=".repeat(52)}`);
console.log(`  ${passed}/${passed + failed} PASS`);
console.log(`${"=".repeat(52)}`);
if (failures.length) {
  console.log("\n失败明细：");
  for (const f of failures) console.log(`  - ${f.name}\n    ${f.msg}`);
}
process.exit(failed ? 1 : 0);
