import { deepRules } from "./deep.js";
import { staticRules } from "./static.js";
import type { Rule } from "../types.js";

/** MCP005 (unverified publisher) was removed in 0.4.0. Its id is not reused. */
export const ALL_RULES: Rule[] = [...staticRules, ...deepRules].sort((a, b) => a.id.localeCompare(b.id));
