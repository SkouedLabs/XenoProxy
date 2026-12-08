/**
 * Zod must not compile schemas with `new Function`: the production CSP sets
 * `require-trusted-types-for 'script'` (deploy/nginx), which blocks it and
 * logs a violation for every schema built. Jitless mode uses the regular
 * parser instead. This module is imported first in main.tsx so the setting
 * applies before any schema is created.
 */
import { z } from 'zod';

z.config({ jitless: true });
