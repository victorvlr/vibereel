import os from 'node:os';
import type { Event, Timeline } from './types.js';


export const MASK = '•••••';


/** Patterns for things that should never end up in a shared video. Order matters: specific first. */
export const SECRET_PATTERNS: { name: string; re: RegExp; keep?: number }[] = [
  { name: 'private-key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g },
  { name: 'anthropic', re: /\bsk-ant-[A-Za-z0-9_-]{8,}/g, keep: 7 },
  { name: 'openai', re: /\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g, keep: 3 },
  { name: 'stripe', re: /\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}/g, keep: 8 },
  { name: 'stripe-webhook', re: /\bwhsec_[A-Za-z0-9]{20,}/g, keep: 6 },
  { name: 'github', re: /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g, keep: 4 },
  { name: 'gitlab', re: /\bglpat-[A-Za-z0-9_-]{16,}/g, keep: 6 },
  { name: 'slack', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g, keep: 5 },
  { name: 'aws-key-id', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, keep: 4 },
  { name: 'google', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, keep: 4 },
  { name: 'huggingface', re: /\bhf_[A-Za-z0-9]{30,}/g, keep: 3 },
  { name: 'npm', re: /\bnpm_[A-Za-z0-9]{30,}/g, keep: 4 },
  // DigitalOcean personal (dop_), OAuth (doo_) and refresh (dor_) tokens share one shape.
  { name: 'digitalocean', re: /\bdo[opr]_v1_[0-9a-f]{64}\b/g, keep: 7 },
  { name: 'resend', re: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{8,}/g, keep: 3 },
  { name: 'sendgrid', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g, keep: 3 },
  { name: 'twilio', re: /\bSK[0-9a-f]{32}\b/g, keep: 2 },
  { name: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, keep: 3 },
  { name: 'bearer', re: /\b(Bearer|Basic|token)\s+[A-Za-z0-9._~+/=-]{16,}/gi },
  { name: 'url-credentials', re: /\b([a-z][a-z0-9+.-]*:\/\/)[^\s:/@]+:[^\s@/]+@/gi },
  { name: 'email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { name: 'groq', re: /\bgsk_[A-Za-z0-9]{52}\b/g, keep: 4 },
  { name: 'replicate', re: /\br8_[A-Za-z0-9]{37}\b/g, keep: 3 },
  { name: 'xai', re: /\bxai-[A-Za-z0-9]{80}\b/g, keep: 4 },\n];

/** KEY=value in env/shell style, e.g. OPENAI_API_KEY=
