import { InkClient } from "../src/index.js";
import { fileURLToPath } from "node:url";

async function main(): Promise<void> {
  const host = process.env.INK_HOST ?? "127.0.0.1";
  const port = Number(process.env.INK_PORT ?? "7777");
  const keyPath = process.env.INK_KEY;
  if (!keyPath) {
    throw new Error("Set INK_KEY to the path of an Ink client private key.");
  }

  const client = new InkClient(host, port, keyPath);
  try {
    await client.connect();
    await client.loadQueries(fileURLToPath(new URL("./queries.iql", import.meta.url)));
    const before = await client.execute("demo.list");
    if ("rows" in before) {
      console.log("Records before append:", before.rows);
    }

    const customer = process.env.INK_CUSTOMER ?? "Acme";
    const amount = Number(process.env.INK_AMOUNT ?? "1250");
    const appended = await client.execute("demo.add", { customer, amount });
    if ("recordId" in appended) {
      console.log(`Added record #${appended.recordId} (${appended.recordHash}).`);
    }

    const after = await client.execute("demo.list");
    if ("rows" in after) {
      console.log("Records after append:", after.rows);
    }
  } finally {
    client.close();
  }
}

main().catch((error: unknown) => {
  console.error("Ink operation failed:", error);
  process.exitCode = 1;
});
