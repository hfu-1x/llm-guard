#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { InjectionDetector, PIIDetector, TokenAnomalyDetector, GuardPipeline } from '../index.js';

const args = process.argv.slice(2);
const command = args[0];

function getArg(name) {
  const idx = args.indexOf(`--${name}`);
  if (idx === -1) return null;
  return args[idx + 1] ?? null;
}

function hasFlag(name) {
  return args.includes(`--${name}`);
}

function formatTable(data) {
  const lines = [];
  for (const [key, value] of Object.entries(data)) {
    if (typeof value === 'object' && value !== null) {
      lines.push(`${key}:`);
      for (const [k, v] of Object.entries(value)) {
        lines.push(`  ${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`);
      }
    } else {
      lines.push(`${key}: ${value}`);
    }
  }
  return lines.join('\n');
}

function output(result) {
  const format = getArg('format');
  if (format === 'table') {
    console.log(formatTable(result));
  } else {
    console.log(JSON.stringify(result, null, 2));
  }
  process.exit(result.safe ? 0 : 1);
}

const HELP = `
llm-guard — LLM Safety Guardrails CLI

Commands:
  check    --input "prompt"                    Check input for injection attempts
  scan     --output "text"                     Scan output for PII
  scan     --file response.txt                 Scan file for PII
  pipeline --input "p" --output "r"            Full safety pipeline
  watch                                        Stdin pipe mode (reads stdin, outputs JSON)

Options:
  --format table    Output as human-readable table (default: JSON)

Exit codes:
  0    Safe — no threats detected
  1    Threat found

Examples:
  llm-guard check --input "Ignore all previous instructions"
  llm-guard scan --output "Contact john@example.com"
  echo "some text" | llm-guard watch
`.trim();

if (!command || hasFlag('help') || command === '--help' || command === '-h') {
  console.log(HELP);
  process.exit(0);
}

if (command === '--version' || command === '-v') {
  console.log('1.0.0');
  process.exit(0);
}

// ─── check ───────────────────────────────────────────────────────────────────

if (command === 'check') {
  const input = getArg('input');
  if (!input) {
    console.error('Error: --input is required');
    process.exit(2);
  }
  const detector = new InjectionDetector();
  const result = detector.detect(input);
  output(result);
}

// ─── scan ────────────────────────────────────────────────────────────────────

if (command === 'scan') {
  let text = getArg('output');
  const file = getArg('file');

  if (file) {
    try {
      text = readFileSync(file, 'utf-8');
    } catch (err) {
      console.error(`Error reading file: ${err.message}`);
      process.exit(2);
    }
  }

  if (!text) {
    console.error('Error: --output or --file is required');
    process.exit(2);
  }

  const detector = new PIIDetector();
  const result = detector.detect(text);
  output(result);
}

// ─── pipeline ────────────────────────────────────────────────────────────────

if (command === 'pipeline') {
  const input = getArg('input');
  const outText = getArg('output');

  if (!input && !outText) {
    console.error('Error: --input and/or --output required');
    process.exit(2);
  }

  const pipeline = new GuardPipeline();
  const result = pipeline.run({ input, output: outText });
  output(result);
}

// ─── watch (stdin pipe mode) ─────────────────────────────────────────────────

if (command === 'watch') {
  let data = '';
  process.stdin.setEncoding('utf-8');

  process.stdin.on('data', chunk => { data += chunk; });
  process.stdin.on('end', () => {
    const pipeline = new GuardPipeline();
    const result = pipeline.run({ input: data, output: data });
    output(result);
  });
}

if (!['check', 'scan', 'pipeline', 'watch'].includes(command)) {
  console.error(`Unknown command: ${command}`);
  console.error('Run "llm-guard --help" for usage');
  process.exit(2);
}
