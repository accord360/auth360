import { cp, mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
export async function materialize(source, basePath = "") {
  if (
    basePath &&
    !/^\/customer-identity\/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|platform-auth)$/.test(
      basePath,
    )
  )
    throw new Error("Invalid public base path");
  const output = await mkdtemp(join(tmpdir(), "customer-ui-"));
  await cp(source, output, { recursive: true });
  for (const file of await readdir(output, { recursive: true })) {
    if (!/\.(?:mjs|cjs|js|json|html|css|map)$/.test(file)) continue;
    const path = join(output, file);
    const text = await readFile(path, "utf8");
    if (text.includes("__AUTH360_CUSTOMER_BASE__"))
      await writeFile(
        path,
        text
          .replaceAll("/__AUTH360_CUSTOMER_BASE__", basePath)
          .replaceAll("__AUTH360_CUSTOMER_BASE__", basePath.replace(/^\//, "")),
      );
  }
  return output;
}
