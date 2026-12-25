/**
 * Zero-dependency SARIF 2.1.0 structural & referential integrity validator
 * for wfguard `toSarif()` output.
 */

const VALID_LEVELS = new Set(["error", "warning", "note", "none"]);

export function validateSarif(sarif) {
  const errors = [];

  if (!sarif || typeof sarif !== "object") {
    return { valid: false, errors: ["SARIF root must be an object"] };
  }

  if (sarif.version !== "2.1.0") {
    errors.push(`Expected sarif.version === "2.1.0", got ${JSON.stringify(sarif.version)}`);
  }

  if (typeof sarif.$schema !== "string" || !sarif.$schema.includes("sarif-2.1.0")) {
    errors.push("Missing or invalid $schema for SARIF 2.1.0");
  }

  if (!Array.isArray(sarif.runs) || sarif.runs.length === 0) {
    errors.push("sarif.runs must be a non-empty array");
    return { valid: false, errors };
  }

  sarif.runs.forEach((run, runIdx) => {
    const prefix = `runs[${runIdx}]`;
    const driver = run?.tool?.driver;
    if (!driver || typeof driver.name !== "string" || !driver.name) {
      errors.push(`${prefix}.tool.driver.name is required`);
    }

    const definedRules = new Set();
    if (!Array.isArray(driver?.rules)) {
      errors.push(`${prefix}.tool.driver.rules must be an array`);
    } else {
      driver.rules.forEach((rule, rIdx) => {
        if (!rule?.id || typeof rule.id !== "string") {
          errors.push(`${prefix}.tool.driver.rules[${rIdx}].id is required`);
        } else {
          definedRules.add(rule.id);
        }
      });
    }

    if (!Array.isArray(run?.results)) {
      errors.push(`${prefix}.results must be an array`);
      return;
    }

    run.results.forEach((res, resIdx) => {
      const rPrefix = `${prefix}.results[${resIdx}]`;
      if (!res?.ruleId || typeof res.ruleId !== "string") {
        errors.push(`${rPrefix}.ruleId is required`);
      } else if (definedRules.size > 0 && !definedRules.has(res.ruleId)) {
        errors.push(`${rPrefix}.ruleId "${res.ruleId}" is not declared in tool.driver.rules`);
      }

      if (!VALID_LEVELS.has(res?.level)) {
        errors.push(`${rPrefix}.level "${res?.level}" must be one of error|warning|note|none`);
      }

      if (!res?.message?.text || typeof res.message.text !== "string") {
        errors.push(`${rPrefix}.message.text is required`);
      }

      const loc = res?.locations?.[0]?.physicalLocation;
      if (!loc?.artifactLocation?.uri) {
        errors.push(`${rPrefix}.locations[0].physicalLocation.artifactLocation.uri is required`);
      }
      if (typeof loc?.region?.startLine !== "number" || loc.region.startLine < 1) {
        errors.push(`${rPrefix}.locations[0].physicalLocation.region.startLine must be >= 1`);
      }
    });
  });

  return { valid: errors.length === 0, errors };
}
