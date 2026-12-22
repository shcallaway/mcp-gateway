import Ajv, { type ValidateFunction } from "ajv";
import addFormats from "ajv-formats";
import Ajv2019 from "ajv/dist/2019.js";
import Ajv2020 from "ajv/dist/2020.js";

const options = {
  strict: false,
  allErrors: true,
  addUsedSchema: false,
  validateFormats: true,
};
const validators = [
  new Ajv(options),
  new Ajv2019(options),
  new Ajv2020(options),
] as const;
for (const validator of validators) addFormats(validator);

function validatorForDialect(dialect: string) {
  if (dialect.includes("2020-12")) return validators[2];
  return dialect.includes("2019-09") ? validators[1] : validators[0];
}
const cache = new Map<string, ValidateFunction | null>();

/** No coercion, defaults, field stripping, remote refs, or execution of async schemas. */
export function validateOperationInput(
  schema: unknown,
  input: unknown,
): { error?: string; warning?: string } {
  if (schema === undefined || schema === null)
    return {
      warning:
        "No input schema is available; the upstream will validate this call.",
    };
  const key = JSON.stringify(schema);
  if (key.length > 256_000)
    return {
      warning:
        "Input schema exceeds the validation size limit; the upstream will validate this call.",
    };
  let validate = cache.get(key);
  if (validate === undefined) {
    try {
      const declared =
        typeof schema === "object"
          ? (schema as Record<string, unknown>).$schema
          : undefined;
      const dialect = typeof declared === "string" ? declared : "";
      const ajv = validatorForDialect(dialect);
      validate = ajv.compile(schema);
      if ("$async" in validate && validate.$async === true) validate = null;
    } catch {
      validate = null;
    }
    const oldest = cache.keys().next().value;
    if (cache.size >= 500 && oldest !== undefined) cache.delete(oldest);
    cache.set(key, validate);
  }
  if (!validate)
    return {
      warning:
        "Input schema is unsupported; the upstream will validate this call.",
    };
  if (validate(input ?? {})) return {};
  // Do not echo argument values or schema-supplied messages into diagnostics.
  const errors = (validate.errors ?? []).slice(0, 8).map((e) => {
    const path = e.instancePath || "/";
    if (e.keyword === "required")
      return `${path}: missing required property ${JSON.stringify(e.params.missingProperty)}`;
    if (e.keyword === "additionalProperties")
      return `${path}: unknown property ${JSON.stringify(e.params.additionalProperty)}`;
    return `${path}: fails ${e.keyword} validation`;
  });
  return { error: errors.join("; ").slice(0, 2000) };
}
