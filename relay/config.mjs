import { homedir } from 'node:os';
import { join } from 'node:path';

export const RELAY_PORT = Number(process.env.CODEX_RELAY_PORT) || 3426;
export const DATA_DIR = process.env.MAGPIE_RELAY_DATA_DIR || join(homedir(), '.config', 'magpie', 'codex-relay');
