import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..");
const guiPath = path.join(repoRoot, "swifttunnel-gui", "Cargo.toml");
const corePath = path.join(repoRoot, "swifttunnel-core", "Cargo.toml");
// Lite is a second client of the same product and reports its own crate
// version to the API. Left out of this check it drifted, and the version gate
// then refused the newest build in the product as too old to connect.
const litePath = path.join(repoRoot, "swifttunnel-lite", "Cargo.toml");

function readCargoVersion(file) {
  const cargoToml = fs.readFileSync(file, "utf8");
  const match = cargoToml.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) {
    throw new Error(`Could not read version from ${file}`);
  }
  return match[1].trim();
}

const expectedVersion = process.argv[2]?.trim();
const guiVersion = readCargoVersion(guiPath);
const coreVersion = readCargoVersion(corePath);
const liteVersion = readCargoVersion(litePath);

if (coreVersion !== guiVersion) {
  throw new Error(
    `Core/GUI version mismatch: swifttunnel-core=${coreVersion} swifttunnel-gui=${guiVersion}`,
  );
}

if (liteVersion !== guiVersion) {
  throw new Error(
    `Lite version mismatch: swifttunnel-lite/Cargo.toml=${liteVersion} gui=${guiVersion}. ` +
      `Lite reports its crate version to the API, so a stale one here is refused by the client version gate.`,
  );
}

if (expectedVersion && guiVersion !== expectedVersion) {
  throw new Error(
    `Desktop version mismatch: expected=${expectedVersion} actual=${guiVersion}`,
  );
}

console.log(`GUI, Core, and Lite versions are in sync at ${guiVersion}`);
