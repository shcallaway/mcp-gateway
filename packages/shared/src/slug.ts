import { z } from "zod";

export const upstreamSlugSchema = z
  .string()
  .min(1)
  .max(40)
  .regex(/^[a-z0-9][a-z0-9-]*$/, "lowercase letters, digits, and dashes only")
  .refine((s) => s !== "gateway", {
    error: '"gateway" is reserved for the built-in management server',
  });
