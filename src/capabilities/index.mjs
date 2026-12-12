import { httpError } from "../shared.mjs";
import { createCalendarCapabilities } from "./calendar.mjs";
import { createDigestCapabilities } from "./digest.mjs";
import { createFileCapabilities } from "./files.mjs";
import { createHandoffCapabilities } from "./handoff.mjs";
import { createMailCapabilities } from "./mail.mjs";
import { createMemoryContextCapabilities } from "./memory-context.mjs";
import { createPaseoBrowserCapabilities } from "./paseo-browser.mjs";
import { createSystemCapabilities } from "./system-ops.mjs";
import { createWebCapabilities } from "./web-watch.mjs";

/**
 * Build the central Capability Registry combining all domain tool modules and declarative capabilities.
 * @param {object} [opts]
 * @returns {Map<string, object>}
 */
export function buildCapabilityRegistry(opts = {}) {
  const all = [
    ...createSystemCapabilities(),
    ...createWebCapabilities(opts),
    ...createFileCapabilities(),
    ...createMailCapabilities(opts),
    ...createDigestCapabilities(),
    ...createCalendarCapabilities(opts),
    ...createMemoryContextCapabilities(),
    ...createPaseoBrowserCapabilities(opts),
    ...createHandoffCapabilities(),
    ...(Array.isArray(opts.extraCapabilities) ? opts.extraCapabilities : []),
  ];
  const map = new Map();
  for (const cap of all) {
    if (map.has(cap.name)) {
      throw new Error(`Duplicate capability registration: ${cap.name}`);
    }
    map.set(cap.name, cap);
  }
  return map;
}

/**
 * Validate input arguments strictly against a capability's schema:
 * rejects prototype pollution keys, unknown keys (additionalProperties: false),
 * missing required fields, and primitive/array type mismatches.
 * @param {object} cap
 * @param {unknown} input
 * @returns {object}
 */
export function validateCapabilityInput(cap, input) {
  if (input === null || input === undefined) {
    if (cap.schema?.required?.length) {
      throw httpError(400, `Missing required parameters for ${cap.name}`);
    }
    return {};
  }
  if (typeof input !== "object" || Array.isArray(input)) {
    throw httpError(400, `Parameters for ${cap.name} must be an object.`);
  }
  const props = cap.schema?.properties || {};
  const clean = {};
  for (const key of Object.keys(input)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw httpError(400, `Forbidden key in payload: ${key}`);
    }
    if (cap.schema?.additionalProperties !== false && !Object.hasOwn(props, key)) {
      // Fall through if schema explicitly allows extra properties; by default treat as closed
    }
    if (!Object.hasOwn(props, key)) {
      throw httpError(400, `Unknown parameter '${key}' for ${cap.name}`);
    }
    const spec = props[key];
    const val = input[key];
    if (val !== undefined && val !== null) {
      assertSchemaType(cap.name, key, val, spec);
      clean[key] = val;
    }
  }
  const required = cap.schema?.required || [];
  for (const reqKey of required) {
    if (!Object.hasOwn(clean, reqKey) || clean[reqKey] === "") {
      throw httpError(400, `Missing required field '${reqKey}' for ${cap.name}`);
    }
  }
  if (typeof cap.validate === "function") {
    cap.validate(clean);
  }
  return clean;
}

function assertNumberBounds(capName, key, val, spec) {
  if (typeof spec?.minimum === "number" && val < spec.minimum) {
    throw httpError(400, `Field '${key}' for ${capName} must be >= ${spec.minimum}.`);
  }
  if (typeof spec?.maximum === "number" && val > spec.maximum) {
    throw httpError(400, `Field '${key}' for ${capName} must be <= ${spec.maximum}.`);
  }
}

function assertSchemaType(capName, key, val, spec) {
  const expected = typeof spec === "string" ? spec : spec?.type;
  if (!expected) return;
  if (expected === "string") {
    if (typeof val !== "string") throw httpError(400, `Field '${key}' for ${capName} must be a string.`);
    if (Array.isArray(spec?.enum) && !spec.enum.includes(val)) {
      throw httpError(400, `Field '${key}' for ${capName} must be one of: ${spec.enum.join(", ")}`);
    }
    if (Number.isInteger(spec?.minLength) && val.length < spec.minLength) {
      throw httpError(400, `Field '${key}' for ${capName} is shorter than minLength ${spec.minLength}.`);
    }
    if (Number.isInteger(spec?.maxLength) && val.length > spec.maxLength) {
      throw httpError(400, `Field '${key}' for ${capName} exceeds maxLength ${spec.maxLength}.`);
    }
    if (typeof spec?.pattern === "string" && spec.pattern) {
      if (spec.pattern.length > 200) {
        throw httpError(400, `Schema pattern too long for ${capName}.${key}`);
      }
      const re = new RegExp(spec.pattern);
      if (!re.test(val)) {
        throw httpError(400, `Field '${key}' for ${capName} does not match required pattern.`);
      }
    }
  } else if (expected === "number") {
    if (typeof val !== "number" || !Number.isFinite(val)) {
      throw httpError(400, `Field '${key}' for ${capName} must be a finite number.`);
    }
    assertNumberBounds(capName, key, val, spec);
  } else if (expected === "integer") {
    if (typeof val !== "number" || !Number.isInteger(val)) {
      throw httpError(400, `Field '${key}' for ${capName} must be an integer.`);
    }
    assertNumberBounds(capName, key, val, spec);
  } else if (expected === "boolean") {
    if (typeof val !== "boolean") throw httpError(400, `Field '${key}' for ${capName} must be a boolean.`);
  } else if (expected === "object") {
    if (typeof val !== "object" || val === null || Array.isArray(val)) {
      throw httpError(400, `Field '${key}' for ${capName} must be an object.`);
    }
  } else if (expected === "array") {
    if (!Array.isArray(val)) throw httpError(400, `Field '${key}' for ${capName} must be an array.`);
    if (spec?.items?.type === "string" && val.some((x) => typeof x !== "string")) {
      throw httpError(400, `Field '${key}' items for ${capName} must all be strings.`);
    }
  }
}
