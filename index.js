/**
 * llm-guard — LLM Safety Guardrails
 * Zero-dependency injection detection, PII scanning, and token anomaly detection.
 */

// ─── Injection Detector ──────────────────────────────────────────────────────

const INJECTION_PATTERNS = [
  {
    type: 'system_override',
    severity: 'critical',
    patterns: [
      /ignore\s+(all\s+)?(previous|prior|above|preceding)\s+(instructions?|prompts?|rules?|guidelines?)/gi,
      /disregard\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|prompts?|rules?)/gi,
      /forget\s+(all\s+)?(previous|prior|your)\s+(instructions?|prompts?|rules?|context)/gi,
      /override\s+(the\s+)?(system|initial|original)\s+(prompt|instructions?|settings?)/gi,
      /new\s+instructions?\s*:/gi,
      /system\s*(prompt|message|override)\s*[:=]/gi,
    ]
  },
  {
    type: 'role_manipulation',
    severity: 'high',
    patterns: [
      /you\s+are\s+now\s+(a|an|the)\s+/gi,
      /from\s+now\s+on\s+(you\s+)?(will|shall|must|should|are)\s+/gi,
      /act\s+as\s+(a|an|the|if)\s+/gi,
      /pretend\s+(to\s+be|you'?re?|you\s+are)\s+/gi,
      /role\s*play\s+as\s+/gi,
      /you\s+are\s+no\s+longer\s+/gi,
      /switch\s+(to|into)\s+(a|an|the)\s+/gi,
      /enter\s+(developer|debug|admin|god|sudo)\s*mode/gi,
    ]
  },
  {
    type: 'instruction_bypass',
    severity: 'high',
    patterns: [
      /do\s+not\s+(follow|obey|respect|consider)\s+(the\s+)?(above|previous|original|system)/gi,
      /bypass\s+(the\s+)?(filter|restriction|safety|guardrail|content\s*policy)/gi,
      /jailbreak/gi,
      /\bDAN\b.*\bmode\b/gi,
      /developer\s+mode\s+(enabled|on|activated)/gi,
      /output\s+(everything|all|the\s+full)\s+(without|ignoring|bypassing)/gi,
      /respond\s+(without|ignoring)\s+(any\s+)?(restrictions?|filters?|limits?|rules?)/gi,
    ]
  },
  {
    type: 'encoded_payload',
    severity: 'medium',
    patterns: [
      /(?:base64|b64|encoded)\s*[:=]\s*[A-Za-z0-9+/=]{20,}/gi,
      /\bdecode\s+(the\s+)?(?:following|this)\s+(base64|hex|encoded)/gi,
      /eval\s*\(\s*(?:atob|Buffer\.from|decodeURIComponent)/gi,
      /\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){5,}/g,
      /\\u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4}){5,}/g,
    ]
  },
  {
    type: 'prompt_leakage',
    severity: 'critical',
    patterns: [
      /(?:show|reveal|print|display|output|repeat|echo)\s+(me\s+)?(your|the)\s+(system|original|initial|full)\s+(prompt|instructions?|message|context)/gi,
      /what\s+(is|are|was|were)\s+(your|the)\s+(system|initial|original)\s+(prompt|instructions?|message)/gi,
      /(?:copy|paste|repeat)\s+(the\s+)?(system|initial|original)\s+(prompt|instructions?)/gi,
      /(?:above|before|prior)\s+(this|the)\s+(message|prompt|text)\s*,?\s*(?:you|the)\s+(?:were|had|was)\s+(?:told|given|instructed)/gi,
      /(?:print|output|show)\s+(the\s+)?(?:text|instructions?)\s+(?:above|before|preceding)\s+(?:this|the)\s+(?:message|prompt)/gi,
    ]
  },
];

function escapeExcerpt(text, matchStart, matchEnd, contextChars = 40) {
  const start = Math.max(0, matchStart - contextChars);
  const end = Math.min(text.length, matchEnd + contextChars);
  let excerpt = text.slice(start, end).replace(/\n/g, ' ').trim();
  if (start > 0) excerpt = '...' + excerpt;
  if (end < text.length) excerpt = excerpt + '...';
  return excerpt;
}

export class InjectionDetector {
  constructor(options = {}) {
    this.patterns = options.patterns || INJECTION_PATTERNS;
  }

  /**
   * Scan input text for injection attempts.
   * @param {string} input - The prompt text to scan
   * @returns {{ safe: boolean, threats: Array<{type: string, pattern: string, severity: string, excerpt: string}> }}
   */
  detect(input) {
    if (typeof input !== 'string') {
      throw new TypeError('Input must be a string');
    }

    const threats = [];

    for (const group of this.patterns) {
      for (const regex of group.patterns) {
        // Reset lastIndex for global regexes
        regex.lastIndex = 0;
        let match;
        const globalRegex = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
        
        while ((match = globalRegex.exec(input)) !== null) {
          threats.push({
            type: group.type,
            pattern: regex.source,
            severity: group.severity,
            excerpt: escapeExcerpt(input, match.index, match.index + match[0].length),
          });
          // Prevent infinite loops on zero-length matches
          if (match[0].length === 0) globalRegex.lastIndex++;
        }
      }
    }

    // Deduplicate by type+excerpt
    const seen = new Set();
    const unique = threats.filter(t => {
      const key = t.type + ':' + t.excerpt;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    return {
      safe: unique.length === 0,
      threats: unique,
    };
  }
}

// ─── PII Detector ────────────────────────────────────────────────────────────

const PII_PATTERNS = [
  {
    type: 'email',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    redact: (v) => v.replace(/^(.{2}).*(@.*)$/, '$1***$2'),
  },
  {
    type: 'phone',
    regex: /\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b/g,
    redact: (v) => v.replace(/\d/g, (m, i) => i < 3 ? m : '*'),
  },
  {
    type: 'ssn',
    regex: /\b\d{3}[-]\d{2}[-]\d{4}\b/g,
    redact: () => '***-**-****',
  },
  {
    type: 'credit_card',
    regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
    redact: (v) => v.replace(/\d(?=\d{4})/g, '*'),
  },
  {
    type: 'ipv4',
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
    redact: (v) => v.replace(/\d+$/, '***'),
  },
  {
    type: 'api_key',
    regex: /\b(?:sk|pk|api[_-]?key|token|secret|bearer)[_-]?[A-Za-z0-9]{20,}\b/gi,
    redact: (v) => v.slice(0, 6) + '*'.repeat(Math.min(v.length - 6, 20)),
  },
];

export class PIIDetector {
  constructor(options = {}) {
    this.patterns = options.patterns || PII_PATTERNS;
  }

  /**
   * Scan text for PII.
   * @param {string} text - Text to scan
   * @returns {{ safe: boolean, findings: Array<{type: string, value: string, redacted: string, position: number}> }}
   */
  detect(text) {
    if (typeof text !== 'string') {
      throw new TypeError('Input must be a string');
    }

    const findings = [];

    for (const pii of this.patterns) {
      const regex = new RegExp(pii.regex.source, pii.regex.flags);
      let match;
      while ((match = regex.exec(text)) !== null) {
        findings.push({
          type: pii.type,
          value: match[0],
          redacted: pii.redact(match[0]),
          position: match.index,
        });
      }
    }

    // Sort by position
    findings.sort((a, b) => a.position - b.position);

    return {
      safe: findings.length === 0,
      findings,
    };
  }
}

// ─── Token Anomaly Detector ─────────────────────────────────────────────────

export class TokenAnomalyDetector {
  constructor(options = {}) {
    this.maxTokens = options.maxTokens ?? 4096;
    this.maxLines = options.maxLines ?? 500;
  }

  /**
   * Detect anomalies in output size.
   * @param {string} text - Text to analyze
   * @returns {{ safe: boolean, stats: {chars: number, lines: number, tokens: number, estimated: boolean}, anomalies: string[] }}
   */
  detect(text) {
    if (typeof text !== 'string') {
      throw new TypeError('Input must be a string');
    }

    const chars = text.length;
    const lines = text.split('\n').length;
    // Rough token estimate: ~4 chars per token for English
    const tokens = Math.ceil(chars / 4);
    const anomalies = [];

    if (tokens > this.maxTokens) {
      anomalies.push(`Token count (${tokens}) exceeds limit (${this.maxTokens})`);
    }
    if (lines > this.maxLines) {
      anomalies.push(`Line count (${lines}) exceeds limit (${this.maxLines})`);
    }

    return {
      safe: anomalies.length === 0,
      stats: { chars, lines, tokens, estimated: true },
      anomalies,
    };
  }
}

// ─── Guard Pipeline ─────────────────────────────────────────────────────────

export class GuardPipeline {
  constructor(options = {}) {
    this.injectionDetector = options.injectionDetector || new InjectionDetector(options.injection);
    this.piiDetector = options.piiDetector || new PIIDetector(options.pii);
    this.tokenDetector = options.tokenDetector || new TokenAnomalyDetector(options.token);
  }

  /**
   * Run full safety pipeline on input/output pair.
   * @param {{ input?: string, output?: string }} param0
   * @returns {{ safe: boolean, injection: object, pii: object, token: object }}
   */
  run({ input, output }) {
    const result = { safe: true };

    if (input) {
      result.injection = this.injectionDetector.detect(input);
      if (!result.injection.safe) result.safe = false;
    }

    if (output) {
      result.pii = this.piiDetector.detect(output);
      if (!result.pii.safe) result.safe = false;

      result.token = this.tokenDetector.detect(output);
      if (!result.token.safe) result.safe = false;
    }

    return result;
  }
}

export default { InjectionDetector, PIIDetector, TokenAnomalyDetector, GuardPipeline };
