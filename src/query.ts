import { readFile } from "node:fs/promises";
import { InkError } from "./errors.js";

const BLOCK_START = /^\s*--\s*#\s*\{\s*(\S+)\s*$/;
const BLOCK_END = /^\s*--\s*#\s*}\s*$/;
const APPEND = /^\s*APPEND\s+TO\s+(?:"((?:[^"\\]|\\.)*)"|([A-Za-z_][A-Za-z0-9_]*))\s*/i;
const PARAMETER = /:([A-Za-z_][A-Za-z0-9_]*)/y;

interface QueryBlock {
  name: string;
  hasChild: boolean;
  lines: string[];
}

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
export type QueryParameters = Record<string, unknown>;

export async function loadQueryFile(path: string): Promise<Record<string, string>> {
  let source: string;
  try {
    source = await readFile(path, "utf8");
  } catch (error) {
    throw new InkError(`Unable to read query file '${path}'.`, { cause: error });
  }
  return parseQueryFile(source, path);
}

export function parseQueryFile(
  source: string,
  fileName = "<string>",
): Record<string, string> {
  const stack: QueryBlock[] = [];
  const queries: Record<string, string> = {};

  for (const [index, line] of source.split(/\r?\n/).entries()) {
    const start = BLOCK_START.exec(line);
    if (start) {
      if (stack.length > 0) {
        const parent = stack.at(-1);
        if (parent) parent.hasChild = true;
      }
      stack.push({ name: start[1]!, hasChild: false, lines: [] });
      continue;
    }

    if (BLOCK_END.test(line)) {
      const block = stack.pop();
      if (!block) {
        throw new InkError(`Unmatched query block close in '${fileName}' on line ${index + 1}.`);
      }
      const text = block.lines.join("\n").trim();
      if (block.hasChild) {
        if (text) {
          throw new InkError(
            `Group '${block.name}' in '${fileName}' cannot contain query text and child blocks at once.`,
          );
        }
        continue;
      }

      const parents = stack.filter((parent) => parent.hasChild).map((parent) => parent.name);
      const name = [...parents, block.name].join(".");
      const statement = text
        .split(/\r?\n/)
        .filter((content) => !/^\s*--\s*#/.test(content) && content.trim().length > 0)
        .join("\n")
        .trim();
      if (!statement) {
        throw new InkError(`Query '${name}' in '${fileName}' is empty.`);
      }
      if (Object.hasOwn(queries, name)) {
        throw new InkError(`Duplicate query '${name}' in '${fileName}'.`);
      }
      queries[name] = statement;
      continue;
    }

    const current = stack.at(-1);
    if (current) {
      current.lines.push(line);
    } else if (line.trim() && !line.trimStart().startsWith("--")) {
      throw new InkError(`Text outside a query block in '${fileName}' on line ${index + 1}.`);
    }
  }

  if (stack.length > 0) {
    throw new InkError(`Unclosed query block in '${fileName}'.`);
  }
  if (Object.keys(queries).length === 0) {
    throw new InkError(`No named queries were found in '${fileName}'.`);
  }
  return queries;
}

export function bindParameters(
  statement: string,
  parameters: QueryParameters = {},
): string {
  let bound = "";
  const used = new Set<string>();
  let inString = false;
  let escaped = false;

  for (let index = 0; index < statement.length; ) {
    const character = statement[index]!;
    if (inString) {
      bound += character;
      if (escaped) escaped = false;
      else if (character === "\\") escaped = true;
      else if (character === '"') inString = false;
      index += 1;
      continue;
    }

    if (character === '"') {
      inString = true;
      bound += character;
      index += 1;
      continue;
    }
    if (character === ":" && (index === 0 || statement[index - 1] !== ":")) {
      PARAMETER.lastIndex = index;
      const match = PARAMETER.exec(statement);
      if (match) {
        const name = match[1]!;
        if (!Object.hasOwn(parameters, name)) {
          throw new InkError(`Missing argument :${name}.`);
        }
        const value = parameters[name];
        if (
          value !== null &&
          typeof value !== "string" &&
          typeof value !== "boolean" &&
          !(typeof value === "number" && Number.isFinite(value))
        ) {
          throw new InkError(`Argument :${name} must be a finite number, string, boolean, or null.`);
        }
        bound += JSON.stringify(value);
        used.add(name);
        index = PARAMETER.lastIndex;
        continue;
      }
    }
    bound += character;
    index += 1;
  }

  const unused = Object.keys(parameters).filter((name) => !used.has(name)).sort();
  if (unused.length > 0) {
    throw new InkError(`Unexpected argument(s): ${unused.join(", ")}.`);
  }
  return bound;
}

export function parseAppend(statement: string): { table: string; data: Record<string, JsonValue> } {
  const match = APPEND.exec(statement);
  if (!match) {
    throw new InkError("Invalid APPEND syntax; expected APPEND TO table { JSON object }.");
  }

  let table = match[1] ?? match[2]!;
  if (match[1] !== undefined) {
    try {
      table = JSON.parse(`"${match[1]}"`) as string;
    } catch (error) {
      throw new InkError("Invalid escape sequence in APPEND table name.", { cause: error });
    }
  }

  const start = statement.indexOf("{", match[0].length);
  if (start < 0) {
    throw new InkError("Expected a JSON object in APPEND statement.");
  }
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < statement.length; index += 1) {
    const character = statement[index]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (character === "\\") escaped = true;
      else if (character === '"') inString = false;
    } else if (character === '"') {
      inString = true;
    } else if (character === "{") {
      depth += 1;
    } else if (character === "}") {
      depth -= 1;
      if (depth === 0) {
        let data: unknown;
        try {
          data = JSON.parse(statement.slice(start, index + 1)) as unknown;
        } catch (error) {
          throw new InkError(`Invalid APPEND JSON object: ${errorMessage(error)}.`, { cause: error });
        }
        if (!isJsonObject(data)) {
          throw new InkError("APPEND payload must be a JSON object.");
        }
        return { table, data };
      }
    }
  }
  throw new InkError("Unterminated JSON object in APPEND statement.");
}

function isJsonObject(value: unknown): value is Record<string, JsonValue> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
