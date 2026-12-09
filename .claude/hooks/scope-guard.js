#!/usr/bin/env node
// PreToolUse guard for Bash. Exit 2 blocks the call; the reason goes to stderr,
// which Claude Code shows to the model. Any unreadable input also blocks (fail closed).
// A backstop only: the real controls are the permission deny list, the sandbox and
// the scope gate that the build itself is asked to implement.
'use strict';

const RULES = [
  [/\bsudo\b/, 'sudo is not allowed during the build'],
  [/\bgit\s+push\b/, 'pushing is done by a human'],
  [/\brm\s+(-[a-zA-Z]*[rR]|--recursive)/, 'recursive rm is not allowed'],
  [/\bdocker\s+system\s+prune\b/, 'docker system prune is not allowed'],
  [/docker\.sock/, 'the host Docker socket must never be mounted'],
  [/\.(ssh|aws|kube|gnupg)\b/, 'credential directories are off limits'],
  [/\.env(?!\.example)\b/, 'env files hold secrets; read .env.example instead'],
];

function block(message) {
  process.stderr.write(`scope-guard: ${message}\n`);
  process.exit(2);
}

let input = '';
process.stdin.on('data', (chunk) => { input += chunk; });
process.stdin.on('end', () => {
  let command;
  try {
    command = String(JSON.parse(input).tool_input.command ?? '');
  } catch {
    block('could not read the tool input, so the command is refused');
  }
  const hit = RULES.find(([pattern]) => pattern.test(command));
  if (hit) block(hit[1]);
});
