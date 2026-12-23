import { deepRules } from "./deep.js";
import { onlineRules } from "./online.js";
import { staticRules } from "./static.js";
import type { Rule } from "../types.js";

/** MCP005 (unverified publisher) was removed in 0.4.0. Its id is not reused. */
export const ALL_RULES: Rule[] = [...staticRules, ...deepRules, ...onlineRules].sort((a, b) => a.id.localeCompare(b.id));
