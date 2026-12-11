import * as fs from 'node:fs';
import * as path from 'node:path';
import type { TestIdentity } from '../types';

/**
 * webmcp-fuzz config file (`--config webmcp-fuzz.config.json`).
 *
 * Every option has a CLI equivalent; flags given on the command line win.
 * String values may reference environment variables as `${NAME}`, so
 * credentials for test identities can come from CI secrets instead of the
 * file. Relative paths are resolved against the config file's directory.
 * Unknown keys are an error, so a typo cannot silently drop a safety setting.
 */
export interface ConfigFile {
  url?: string;
  active?: boolean;
  allowStateChanges?: boolean;
  confirmTarget?: string;
  timeout?: number;
  callTimeout?: number;
  headers?: Record<string, string>;
  tools?: string[];
  format?: string;
  output?: string;
  htmlOutput?: string;
  markdownOutput?: string;
  failOn?: string;
  baseline?: string;
  compare?: string;
  seed?: number;
  mutations?: number;
  chains?: boolean;
  maxChains?: number;
  traceOutput?: string;
  identities?: TestIdentity[];
  anonymous?: boolean;
  headless?: boolean;
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

const KEYS: Record<keyof ConfigFile, 'string' | 'boolean' | 'number' | 'headers' | 'strings' | 'identities'> = {
  url: 'string',
  active: 'boolean',
  allowStateChanges: 'boolean',
  confirmTarget: 'string',
  timeout: 'number',
  callTimeout: 'number',
  headers: 'headers',
  tools: 'strings',
  format: 'string',
  output: 'string',
  htmlOutput: 'string',
  markdownOutput: 'string',
  failOn: 'string',
  baseline: 'string',
  compare: 'string',
  seed: 'number',
  mutations: 'number',
  chains: 'boolean',
  maxChains: 'number',
  traceOutput: 'string',
  identities: 'identities',
  anonymous: 'boolean',
  headless: 'boolean',
};
const PATH_KEYS = ['output', 'htmlOutput', 'markdownOutput', 'baseline', 'compare', 'traceOutput'] as const;

/** Replace `${NAME}` with process.env.NAME; a missing variable is an error, never an empty string. */
export function expandEnv(v: unknown, where: string, env: NodeJS.ProcessEnv = process.env): unknown {
  if (typeof v === 'string') {
    return v.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, name: string) => {
      const val = env[name];
      if (val === undefined) throw new ConfigError(`${where}: environment variable ${name} is not set`);
      return val;
    });
  }
  if (Array.isArray(v)) return v.map((x, i) => expandEnv(x, `${where}[${i}]`, env));
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, expandEnv(x, `${where}.${k}`, env)]));
  }
  return v;
}

function isStringMap(v: unknown): v is Record<string, string> {
  return !!v && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every((x) => typeof x === 'string');
}

function validateIdentities(v: unknown, baseDir: string): TestIdentity[] {
  if (!Array.isArray(v)) throw new ConfigError('identities must be an array');
  const names = new Set<string>();
  return v.map((raw, i) => {
    const w = `identities[${i}]`;
    if (!raw || typeof raw !== 'object') throw new ConfigError(`${w} must be an object`);
    const id = raw as Record<string, unknown>;
    for (const k of Object.keys(id)) if (!['name', 'headers', 'cookies', 'storageState', 'markers'].includes(k)) throw new ConfigError(`${w}: unknown key "${k}"`);
    if (typeof id.name !== 'string' || !/^[A-Za-z0-9_.-]{1,40}$/.test(id.name)) throw new ConfigError(`${w}.name must be 1-40 characters [A-Za-z0-9_.-]`);
    if (id.name === 'anonymous') throw new ConfigError(`${w}.name "anonymous" is reserved`);
    if (names.has(id.name)) throw new ConfigError(`${w}.name "${id.name}" is used twice`);
    names.add(id.name);
    if (id.headers !== undefined && !isStringMap(id.headers)) throw new ConfigError(`${w}.headers must map names to strings`);
    if (id.cookies !== undefined) {
      if (!Array.isArray(id.cookies) || !id.cookies.every((c) => c && typeof c.name === 'string' && typeof c.value === 'string'))
        throw new ConfigError(`${w}.cookies must be [{ "name": "...", "value": "..." }]`);
    }
    if (id.storageState !== undefined && typeof id.storageState !== 'string') throw new ConfigError(`${w}.storageState must be a path`);
    if (!Array.isArray(id.markers) || !id.markers.length || !id.markers.every((m) => typeof m === 'string' && m.length >= 4))
      throw new ConfigError(`${w}.markers must list at least one string (4+ characters) found only in this identity's private data`);
    if (!id.headers && !id.cookies && !id.storageState) throw new ConfigError(`${w} needs headers, cookies or storageState`);
    return {
      name: id.name,
      headers: id.headers as Record<string, string> | undefined,
      cookies: id.cookies as TestIdentity['cookies'],
      storageState: typeof id.storageState === 'string' ? path.resolve(baseDir, id.storageState) : undefined,
      markers: id.markers as string[],
    };
  });
}

export function parseConfig(json: unknown, baseDir: string, env: NodeJS.ProcessEnv = process.env): ConfigFile {
  if (!json || typeof json !== 'object' || Array.isArray(json)) throw new ConfigError('config must be a JSON object');
  const raw = json as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [k, v0] of Object.entries(raw)) {
    if (k === '$schema' || k === '//') continue;
    const kind = KEYS[k as keyof ConfigFile];
    if (!kind) throw new ConfigError(`unknown key "${k}"`);
    const v = expandEnv(v0, k, env);
    switch (kind) {
      case 'string':
        if (typeof v !== 'string') throw new ConfigError(`${k} must be a string`);
        break;
      case 'boolean':
        if (typeof v !== 'boolean') throw new ConfigError(`${k} must be true or false`);
        break;
      case 'number':
        if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new ConfigError(`${k} must be a non-negative number`);
        break;
      case 'headers':
        if (!isStringMap(v)) throw new ConfigError(`${k} must map header names to strings`);
        break;
      case 'strings':
        if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) throw new ConfigError(`${k} must be an array of strings`);
        break;
      case 'identities':
        out[k] = validateIdentities(v, baseDir);
        continue;
    }
    out[k] = v;
  }
  for (const k of PATH_KEYS) if (typeof out[k] === 'string') out[k] = path.resolve(baseDir, out[k] as string);
  return out as ConfigFile;
}

export function loadConfig(file: string): ConfigFile {
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw new ConfigError(`cannot read config file ${file}: ${(e as Error).message}`);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new ConfigError(`config file ${file} is not valid JSON: ${(e as Error).message}`);
  }
  try {
    return parseConfig(json, path.dirname(path.resolve(file)));
  } catch (e) {
    if (e instanceof ConfigError) throw new ConfigError(`${file}: ${e.message}`);
    throw e;
  }
}
