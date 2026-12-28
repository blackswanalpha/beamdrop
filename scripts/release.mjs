// Release helper for over-the-air updates.
//
//   npm run release:key   create the signing key (once)
//   npm run release       build the signed installer and latest.json into build/
//
// Installed copies read latest.json from the newest GitHub release and only
// install a file that was signed with the private key.
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = "https://github.com/blackswanalpha/beamdrop";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const configPath = join(root, "src-tauri", "tauri.conf.json");
const keyPath = process.env.BEAMDROP_KEY || join(homedir(), ".tauri", "beamdrop.key");

function fail(message) {
  console.error(message);
  process.exit(1);
}

function tauri(args, env = {}) {
  const cli = join(root, "node_modules", "@tauri-apps", "cli", "tauri.js");
  if (!existsSync(cli)) fail("Run npm install first.");
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, ...env },
  });
  if (result.status !== 0) fail("The Tauri command failed.");
}

function readConfig() {
  return JSON.parse(readFileSync(configPath, "utf8"));
}

function createKey() {
  if (readConfig().plugins.updater.pubkey) {
    fail("tauri.conf.json already has a public key. Installed copies trust only that key, so replacing it would cut them off from updates.");
  }
  if (!existsSync(`${keyPath}.pub`)) tauri(["signer", "generate", "-w", keyPath]);
  const pubkey = readFileSync(`${keyPath}.pub`, "utf8").trim();
  const text = readFileSync(configPath, "utf8");
  writeFileSync(configPath, text.replace('"pubkey": ""', `"pubkey": "${pubkey}"`));
  console.log(`\nPublic key saved in src-tauri/tauri.conf.json. Commit that file.`);
  console.log(`Private key: ${keyPath}. Back it up with its password and never commit it.`);
  console.log("Without it, installed copies can't be updated any more.");
}

function build() {
  const { version, plugins } = readConfig();
  if (!plugins.updater.pubkey) fail("There is no signing key yet. Run: npm run release:key");
  const others = {
    "package.json": JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version,
    "Cargo.toml": /^version = "(.+)"/m.exec(readFileSync(join(root, "src-tauri", "Cargo.toml"), "utf8"))[1],
  };
  for (const [file, found] of Object.entries(others)) {
    if (found !== version) fail(`${file} says version ${found}, tauri.conf.json says ${version}. Make them equal.`);
  }
  if (!process.env.TAURI_SIGNING_PRIVATE_KEY && !existsSync(keyPath)) fail(`The private key is missing: ${keyPath}`);

  tauri(["build", "--config", JSON.stringify({ bundle: { createUpdaterArtifacts: true } })], {
    TAURI_SIGNING_PRIVATE_KEY: process.env.TAURI_SIGNING_PRIVATE_KEY || keyPath,
  });

  const name = `BeamDrop_${version}_x64-setup.exe`;
  const output = join(process.env.CARGO_TARGET_DIR || join(root, "src-tauri", "target"), "release", "bundle", "nsis");
  const folder = join(root, "build");
  mkdirSync(folder, { recursive: true });
  for (const file of [name, `${name}.sig`]) {
    copyFileSync(join(output, file), join(folder, file));
    rmSync(join(output, file));
  }
  const manifest = {
    version,
    pub_date: new Date().toISOString(),
    platforms: {
      "windows-x86_64": {
        signature: readFileSync(join(folder, `${name}.sig`), "utf8").trim(),
        url: `${REPO}/releases/download/v${version}/${name}`,
      },
    },
  };
  writeFileSync(join(folder, "latest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`\nAttach both files to the GitHub release v${version}, marked as the latest release:`);
  console.log(`  ${join(folder, name)}`);
  console.log(`  ${join(folder, "latest.json")}`);
}

const command = process.argv[2];
if (command === "key") createKey();
else if (command === "build") build();
else fail("Usage: node scripts/release.mjs key|build");
