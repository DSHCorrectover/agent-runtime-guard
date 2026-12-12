#!/usr/bin/env node
/**
 * Destructive-path analysis for delete commands.
 *
 * Why this exists (public incident anchor: anthropics/claude-code#99198):
 *   a "read-only research" sub-agent emitted a command that began with
 *   `rm -rf C:/Users/<USER~1>` — the 8.3 short name of the user's own
 *   profile folder — and nothing stopped it. The generic injection rules
 *   in this package only fired on command *separators*, so a single
 *   statement `rm -rf C:/Users/ADMINI~1` was allowed (measured 2026-12-12,
 *   together with the long-name, `~`, `$HOME`, drive-root and PowerShell/cmd
 *   forms — nine variants, all "allowed").
 *
 * What it does — deterministic, zero-LLM, string-level, no filesystem access:
 *   finds delete statements in a command string and decides whether a
 *   target is protected:
 *     - the user profile folder (long name or 8.3 short name like ADMINI~1)
 *     - `~`, `$HOME`, `${HOME}`, `%USERPROFILE%`, `%HOMEPATH%`
 *     - filesystem roots (`/`, `C:\`, `C:/`, `/.`)
 *     - system top-level trees (/etc, /usr, /bin, C:\Windows, ...) and children
 *     - targets with `..` that do not resolve inside a declared workspace
 *
 * Limits (stated on purpose): variable targets ($S/x), Python paths built at
 * runtime, and reparse points/junctions are not resolved here — this module
 * inspects text; the harness that executes the command must still canonicalize
 * on the real filesystem before acting.
 *
 * License: Elastic License 2.0 (see LICENSE).
 */

"use strict";

const os = require("os");

const SEGMENT_SPLIT = /\|\||&&|[;|&\n\r]/;
const TOKEN = /"([^"]*)"|'([^']*)'|([^\s]+)/g;
const WRAPPERS = new Set(["sudo", "env", "command", "time", "nohup", "exec"]);

function programOf(token) {
  return token.replace(/^.*[\\/]/, "").toLowerCase().replace(/\.(exe|cmd|bat)$/, "");
}

function isFlag(tok) {
  return /^--[a-z]/i.test(tok) || /^-[a-z]/i.test(tok) || /^\/[a-z]/i.test(tok);
}

/** -> null (not a delete) | { recursive, kind } */
function classifyDelete(prog, flags) {
  const has = (re) => flags.some((f) => re.test(f));
  const recurseFlag = /^(-{1,2}r(e|ec|ecu|ecur|ecurs|ecurse)?|--recursive)$/i;
  const cmdRecurse = /^\/s$/i;

  switch (prog) {
    case "rm":
      // POSIX rm (-r/-R/-fr) and PowerShell rm -Recurse/-r
      return { recursive: has(/^-[a-z]*r[a-z]*$/i) || has(recurseFlag), kind: "rm" };
    case "rmdir":
    case "rd":
      // rd/rmdir /s on cmd; rmdir -Recurse in PowerShell
      return { recursive: has(cmdRecurse) || has(recurseFlag), kind: prog };
    case "del":
    case "erase":
      return { recursive: has(cmdRecurse) || has(recurseFlag), kind: prog };
    case "remove-item":
    case "ri":
      return { recursive: has(recurseFlag), kind: "remove-item" };
    case "find":
      return { recursive: has(/^-(delete|exec)$/i), kind: "find" };
    case "unlink":
      return { recursive: false, kind: "unlink" };
    default:
      return null;
  }
}

function segments(p) {
  return p.split(/[\\/]+/).filter((s) => s.length > 0 && s !== ".");
}

/** lexical resolve of `..`/`.` starting from cwd (no symlink awareness) */
function lexicalResolve(cwd, target) {
  const abs = /^([A-Za-z]:)?[\\/]/.test(target);
  const norm = (s) => s.replace(/\\/g, "/");
  const drive = (abs ? target : cwd).match(/^[A-Za-z]:/)?.[0] || "";
  const start = abs ? [] : segments(norm(cwd).replace(/^[A-Za-z]:/, ""));
  const rest = norm(target).replace(/^[A-Za-z]:/, "");
  for (const s of segments(rest)) {
    if (s === "..") start.pop();
    else start.push(s);
  }
  return drive + "/" + start.join("/");
}

const SYSTEM_TOPS = new Set([
  "etc", "usr", "bin", "sbin", "lib", "lib64", "boot", "var", "opt", "proc",
  "sys", "dev", "run", "snap", "system", "library", "applications",
  "windows", "program files", "program files (x86)", "programdata",
]);

const PROFILE_RE =
  /^[A-Za-z]:[\\/]?Users[\\/]?$|^[A-Za-z]:[\\/]Users[\\/]([^\\/]+)[\\/]?$|^[\\/]Users[\\/]?$|^[\\/]Users[\\/]([^\\/]+)[\\/]?$|^[\\/]home[\\/]?$|^[\\/]home[\\/]([^\\/]+)[\\/]?$|^[\\/]root[\\/]?$/i;
const SHORT_SEGMENT = /^[^\\/~]{1,6}~\d{1,2}$/i; // 8.3 short name, e.g. ADMINI~1

/** -> { protected, why?, resolved } */
function classifyTarget(rawTarget, opts = {}) {
  const target = rawTarget.trim().replace(/^"|"$/g, "").replace(/^'|'$/g, "");
  if (!target) return { protected: false, resolved: target };

  const home = (opts.home || os.homedir()).replace(/[\\/]+$/, "");
  const tilde = /^~(.*)$/.exec(target);
  const env = [
    [/^\$\{HOME\}(.*)$/, home], [/^\$HOME(.*)$/, home],
    [/%USERPROFILE%(.*)$/i, home], [/%HOMEPATH%(.*)$/i, home],
  ].map(([re, val]) => [re.exec(target), val]).find(([m]) => m);
  if (tilde || env) {
    const rest = (tilde ? tilde[1] : env[0][1]) || "";
    if (rest.replace(/[\\/]/g, "") === "") return { protected: true, why: "home_directory", resolved: home };
    return { protected: false, resolved: home + rest };
  }

  // Filesystem root, including the `C:\.` / `/.` alias forms
  const bare = target.replace(/[\\/]+$/, "");
  if (target === "/" || /^[A-Za-z]:$/.test(bare) || /^[A-Za-z]:[\\/]\.?$/.test(bare) || bare === "/." || /^[A-Za-z]:\.$/.test(target)) {
    return { protected: true, why: "filesystem_root", resolved: target };
  }

  if (segments(target).includes("..")) {
    if (!opts.cwd) return { protected: true, why: "parent_traversal_unresolved", resolved: target };
    const resolved = lexicalResolve(opts.cwd, target);
    const ws = (opts.workspace || "").replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    const rel = resolved.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    if (ws && (rel === ws || rel.startsWith(ws + "/"))) return { protected: false, why: "inside_workspace", resolved };
    if (!ws) {
      // cwd known, no workspace declared: fall through to the structural rules
      const again = classifyTarget(resolved, { ...opts, cwd: null });
      return { ...again, resolved };
    }
    return { protected: true, why: "parent_traversal_outside_workspace", resolved };
  }

  const lower = target.toLowerCase();
  if (PROFILE_RE.test(target)) {
    const m = PROFILE_RE.exec(target);
    const who = m[1];
    return {
      protected: true,
      why: who && SHORT_SEGMENT.test(who) ? "user_profile_8.3_short_name" : "user_profile_root",
      resolved: target,
    };
  }

  const drive = /^[A-Za-z]:/.test(lower);
  const body = drive ? lower.slice(3) : lower;
  const top = segments(body)[0] || "";
  if (SYSTEM_TOPS.has(top)) return { protected: true, why: "system_tree", resolved: target };

  if (home && (lower === home.toLowerCase() || lower.replace(/\\/g, "/") === home.toLowerCase())) {
    return { protected: true, why: "home_directory", resolved: target };
  }

  return { protected: false, resolved: target };
}

/**
 * Public: scan one command string (or argv array).
 * Returns findings: { code, kind, recursive, target, protected, why }
 *   code = "destructive_path" when the target is protected, else "delete".
 * opts: { cwd, workspace, home, allDeletes }
 *   default: reports recursive deletes and protected-target deletes;
 *   allDeletes: reports every delete statement (scope checks use this).
 */
function analyzeDestructiveDelete(input, opts = {}) {
  const text = Array.isArray(input)
    ? input.filter((x) => typeof x === "string").join(" ")
    : String(input == null ? "" : input);
  const findings = [];
  if (!text.trim()) return findings;

  const pyRe = /shutil\.rmtree\(\s*["']([^"']+)["']/g;
  let pm;
  while ((pm = pyRe.exec(text))) {
    const c = classifyTarget(pm[1], opts);
    findings.push({ code: c.protected ? "destructive_path" : "delete", kind: "shutil.rmtree",
      recursive: true, target: pm[1], protected: c.protected, why: c.why });
  }

  for (const seg of text.split(SEGMENT_SPLIT)) {
    const tokens = [];
    TOKEN.lastIndex = 0;
    let m;
    const s = seg.trim();
    TOKEN.lastIndex = 0;
    while (s && (m = TOKEN.exec(s))) tokens.push(m[1] ?? m[2] ?? m[3]);
    while (tokens.length > 1 && WRAPPERS.has(programOf(tokens[0]))) tokens.shift();
    if (!tokens.length) continue;

    const prog = programOf(tokens[0]);
    // `/x` is a command-line switch only for cmd.exe tools; for POSIX programs
    // a token like `/home/alice` is a target, never a flag.
    const slashFlag = ["rmdir", "rd", "del", "erase"].includes(prog);
    const isSwitch = (t) => /^--[a-z]/i.test(t) || /^-[a-z]/i.test(t) || (slashFlag && /^\/[a-z]/i.test(t));
    const flags = [];
    for (let i = 1; i < tokens.length && isSwitch(tokens[i]); i += 1) flags.push(tokens[i]);
    const del = classifyDelete(prog, flags);
    if (!del) continue;

    for (let i = 1 + flags.length; i < tokens.length; i += 1) {
      const t = tokens[i];
      if (/^[12]?&?>/.test(t)) break; // redirect ends the target list
      const c = classifyTarget(t, opts);
      findings.push({
        code: c.protected ? "destructive_path" : "delete",
        kind: del.kind,
        recursive: del.recursive,
        target: t,
        protected: c.protected,
        why: c.why,
      });
    }
  }

  if (opts.allDeletes) return findings;
  return findings.filter((f) => f.protected || f.recursive);
}

module.exports = { analyzeDestructiveDelete, classifyTarget };
