import type { Request, Response, NextFunction } from "express";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";

/** Serve public, pre-signed packages from the publisher's read-only artefact mount. */
export async function reviewedLens(req: Request, res: Response, next: NextFunction) {
  res.set("Cache-Control", "no-store");
  const directory = process.env.REVIEWED_LENS_DIR;
  const id = req.params.packageId;
  if (!directory || !/^[a-f0-9]{64}$/.test(id)) return res.sendStatus(404);
  try {
    const bytes = await readFile(join(directory, id + ".json"));
    if (bytes.length > 65536 || createHash("sha256").update(bytes).digest("hex") !== id)
      return res.sendStatus(404);
    return res.type("application/json").send(bytes);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return res.sendStatus(404);
    return next(error);
  }
}
