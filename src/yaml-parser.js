/**
 * Zero-dependency, line-aware YAML subset parser tailored for GitHub Actions workflows.
 * Preserves 1-indexed line numbers for every key, step, and scalar so security findings
 * report exact source locations without external dependencies (works in Node.js & Workers).
 */

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseScalar(raw) {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlow(inner).map((item) => parseScalar(item));
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const pair of splitFlow(inner)) {
      const idx = pair.indexOf(":");
      if (idx !== -1) {
        const k = parseScalar(pair.slice(0, idx));
        const v = parseScalar(pair.slice(idx + 1));
        obj[String(k)] = v;
      }
    }
    return obj;
  }
  return s;
}

function splitFlow(str) {
  const parts = [];
  let cur = "";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== "\\") inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") depth--;
      else if (ch === "," && depth === 0) {
        parts.push(cur);
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim() !== "") parts.push(cur);
  return parts;
}

function splitKeyValue(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === ":" && !inSingle && !inDouble) {
      if (i === text.length - 1 || /\s/.test(text[i + 1])) {
        const key = text.slice(0, i).trim().replace(/^['"]|['"]$/g, "");
        const val = text.slice(i + 1).trim();
        return { key, val };
      }
    }
  }
  return null;
}

/**
 * Parse YAML text into a plain JS object plus a `lines` metadata map (`path -> lineNumber`).
 * @param {string} source
 * @returns {{ data: any, lines: Map<string, number>, rawLines: string[] }}
 */
export function parseWorkflowYaml(source) {
  if (typeof source !== "string") {
    throw new TypeError("Workflow YAML source must be a string");
  }
  const rawLines = source.replace(/\r\n/g, "\n").split("\n");
  const lines = new Map();

  // Preprocess non-empty, non-comment lines with indent & 1-indexed line number
  const tokens = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const noComment = stripComment(raw);
    if (noComment.trim() === "" || noComment.trim() === "---" || noComment.trim() === "...") {
      continue;
    }
    const indent = raw.search(/\S/);
    tokens.push({
      lineNo: i + 1,
      indent,
      text: noComment.trim(),
      raw,
    });
  }

  let idx = 0;

  function collectBlockScalar(baseIndent, style, startLineNo) {
    const blockLines = [];
    let blockIndent = null;
    // Scan directly from rawLines starting after startLineNo
    for (let ln = startLineNo; ln < rawLines.length; ln++) {
      const r = rawLines[ln];
      if (r.trim() === "") {
        blockLines.push("");
        continue;
      }
      const ind = r.search(/\S/);
      if (ind <= baseIndent) {
        break;
      }
      if (blockIndent === null) blockIndent = ind;
      blockLines.push(r.slice(Math.min(ind, blockIndent)));
    }
    // Advance token index past all lines consumed by the block scalar
    const endLineNo = startLineNo + blockLines.length;
    while (idx < tokens.length && tokens[idx].lineNo <= endLineNo) {
      idx++;
    }
    // Trim trailing empty lines unless '+' chomping
    while (blockLines.length > 0 && blockLines[blockLines.length - 1] === "") {
      blockLines.pop();
    }
    return style.startsWith(">") ? blockLines.join(" ") : blockLines.join("\n");
  }

  function parseBlock(minIndent, pathPrefix) {
    if (idx >= tokens.length || tokens[idx].indent < minIndent) {
      return null;
    }
    const first = tokens[idx];
    if (first.text.startsWith("- ") || first.text === "-") {
      return parseSequence(first.indent, pathPrefix);
    }
    return parseMapping(first.indent, pathPrefix);
  }

  function parseSequence(seqIndent, pathPrefix) {
    const arr = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) break;
      if (!(tok.text.startsWith("- ") || tok.text === "-")) break;

      const itemPath = `${pathPrefix}[${arr.length}]`;
      lines.set(itemPath, tok.lineNo);

      const rest = tok.text === "-" ? "" : tok.text.slice(2).trim();
      idx++;

      if (rest === "") {
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          arr.push(parseBlock(tokens[idx].indent, itemPath));
        } else {
          arr.push(null);
        }
      } else {
        const kv = splitKeyValue(rest);
        if (kv) {
          // Inline mapping inside sequence item (e.g., `- name: Checkout`)
          const obj = {};
          const keyPath = `${itemPath}.${kv.key}`;
          lines.set(keyPath, tok.lineNo);
          if (kv.val === "|" || kv.val === "|-" || kv.val === "|+" || kv.val === ">" || kv.val === ">-") {
            obj[kv.key] = collectBlockScalar(seqIndent, kv.val, tok.lineNo);
          } else if (kv.val === "") {
            if (idx < tokens.length && tokens[idx].indent > seqIndent) {
              obj[kv.key] = parseBlock(tokens[idx].indent, keyPath);
            } else {
              obj[kv.key] = null;
            }
          } else {
            obj[kv.key] = parseScalar(kv.val);
          }
          // Parse remaining keys belonging to this sequence item's mapping
          if (idx < tokens.length && tokens[idx].indent > seqIndent) {
            const subMap = parseMapping(tokens[idx].indent, itemPath);
            if (subMap && typeof subMap === "object" && !Array.isArray(subMap)) {
              Object.assign(obj, subMap);
            }
          }
          arr.push(obj);
        } else {
          arr.push(parseScalar(rest));
        }
      }
    }
    return arr;
  }

  function parseMapping(mapIndent, pathPrefix) {
    const obj = {};
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        // Unexpected extra indent; stop this mapping
        break;
      }
      if (tok.text.startsWith("- ") || tok.text === "-") break;

      const kv = splitKeyValue(tok.text);
      if (!kv) {
        idx++;
        continue;
      }
      const keyPath = pathPrefix ? `${pathPrefix}.${kv.key}` : kv.key;
      lines.set(keyPath, tok.lineNo);
      idx++;

      if (kv.val === "|" || kv.val === "|-" || kv.val === "|+" || kv.val === ">" || kv.val === ">-") {
        obj[kv.key] = collectBlockScalar(mapIndent, kv.val, tok.lineNo);
      } else if (kv.val === "") {
        if (idx < tokens.length && tokens[idx].indent > mapIndent) {
          obj[kv.key] = parseBlock(tokens[idx].indent, keyPath);
        } else if (
          idx < tokens.length &&
          tokens[idx].indent === mapIndent &&
          (tokens[idx].text.startsWith("- ") || tokens[idx].text === "-")
        ) {
          // YAML allows sequence items at the same indent as the parent key
          obj[kv.key] = parseSequence(mapIndent, keyPath);
        } else {
          obj[kv.key] = null;
        }
      } else {
        obj[kv.key] = parseScalar(kv.val);
      }
    }
    return obj;
  }

  const data = tokens.length > 0 ? parseBlock(tokens[0].indent, "") : {};
  return { data: data || {}, lines, rawLines };
}
