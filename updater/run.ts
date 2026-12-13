import { checkPublishedIndex } from "./check.ts";
import { identity, refresh } from "./refresh.ts";

try {
  const status = await refresh(fetch, () => identity(fetch, process.env));
  for (const [id, result] of Object.entries(status)) console.log(id, result);
  if (Object.values(status).includes("failed")) process.exitCode = 1;
  await checkPublishedIndex().catch(() => {
    console.error("Published coverage check failed.");
    process.exitCode = 1;
  });
} catch {
  // Never emit network exceptions, response bodies, indicators or credentials.
  console.error("Unable to start the refresh. Check workflow identity and publisher availability.");
  process.exitCode = 1;
}
