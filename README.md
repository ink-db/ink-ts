# Ink TypeScript

Ink TypeScript is an asynchronous client for the [Ink append-only database](https://github.com/ink-db/Ink). It connects to the Ink TCP server using IWP/1.0, authenticates with Ed25519, executes IQL queries, and signs appended records.

## Requirements

- Node.js 20 or newer
- An Ink server listening over TCP (port `7777` by default)
- A client private key containing a 32-byte Ed25519 seed, either raw or as 64 hexadecimal characters

Install dependencies and build the package:

```sh
npm install
npm run build
```

Generate a key with the Ink CLI and grant its public key the required database role:

```sh
ink keygen --out alice.key
```

Start the Ink server from the Ink repository:

```sh
ink serve --dir ./data --bind 127.0.0.1:7777
```

## Async usage

```ts
import { InkClient } from "ink-ts";

const ink = new InkClient("127.0.0.1", 7777, "./alice.key");

try {
  await ink.connect();
  const result = await ink.query('READ FROM "sales" LIMIT 10');
  console.log(result.rows);

  const appended = await ink.append("sales", {
    customer: "Acme",
    amount: 1250,
  });
  console.log(`Added record #${appended.recordId}`);
} finally {
  ink.close();
}
```

Query calls return a `QueryResult` containing columns, JSON rows, row count, and execution time. Append calls return an `AppendResult` with the record ID, BLAKE3 hash, and timestamp. Protocol `u64` values are exposed as JavaScript `bigint` to preserve their full precision.

## Named queries

Query files use nested comment blocks to register statements by name:

```iql
-- #{ sales
-- #    { list
READ FROM "sales" WHERE amount >= :minimum
-- #    }
-- #    { add
APPEND TO "sales" {"customer": :customer, "amount": :amount}
-- #    }
-- #}
```

Load and execute named queries:

```ts
await ink.loadQueries("./queries.iql");
const rows = await ink.execute("sales.list", { minimum: 1000 });
const added = await ink.execute("sales.add", {
  customer: "Acme",
  amount: 1500,
});
```

Parameters are encoded as JSON values and substituted only outside quoted IQL strings. Supported parameter values are strings, finite numbers, booleans, and `null`. Every supplied parameter must be used. `loadQueries()` accepts one or more IQL file paths.

## Complete example

The [`example/`](example/) directory contains a runnable program and named queries. Configure `INK_HOST`, `INK_PORT`, and `INK_KEY`, then run:

```sh
npx tsx example/main.ts
```

The example appends one record each time it runs. Do not store private keys in the repository.

## Compatibility and security

Ink TypeScript is a client library, not a local database engine. Records remain append-only; corrections must use the IQL operations supported by the server. The current Ink TCP transport does not encrypt traffic. Use a trusted network or a secure tunnel, and protect private key files.

## Development

```sh
npm test
npm run build
```
