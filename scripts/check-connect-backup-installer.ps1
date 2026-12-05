$ErrorActionPreference = 'Stop'
$repo = 'Swift-tunnel/swifttunnel-app'
$tag = 'v3.9.12'
$version = '3.9.12'
$commit = 'ab3ce1d9d747489c2af47a39f95cb8a00a290e94'
$arch = $env:SWIFT_SMOKE_ARCH
$app = $env:SWIFT_SMOKE_APP
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $arch -notin @('x64', 'arm64') -or $arch -ne $env:RUNNER_ARCH -or
    $app -notin @('Desktop', 'Lite')) {
    throw 'This installer smoke must run in its disposable GitHub-hosted Windows runner.'
}

$prefix = if ($app -eq 'Desktop') { 'SwiftTunnel' } else { 'SwiftTunnelLite' }
$product = if ($app -eq 'Desktop') { 'SwiftTunnel' } else { 'SwiftTunnel Lite' }
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$installed = Join-Path $programFiles $product
if (Test-Path -LiteralPath $installed) { throw 'Expected a clean Windows install state.' }

$draft = gh release view $tag --repo $repo --json isDraft,tagName | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$draft.isDraft -or $draft.tagName -cne $tag) {
    throw 'The requested release must still be a draft.'
}
$root = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ('swift-check-' + [guid]::NewGuid()))
$name = "${prefix}_${version}_${arch}_en-US.msi"
$msi = Join-Path $root.FullName $name
gh release download $tag --repo $repo --pattern $name --pattern latest.json --pattern swifttunnel-update-manifest.json --pattern swifttunnel-update-manifest.sig --dir $root.FullName
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $msi -PathType Leaf)) { throw 'Draft download failed.' }
gh attestation verify $msi --repo $repo --signer-workflow "$repo/.github/workflows/release.yml" --source-digest $commit --deny-self-hosted-runners
if ($LASTEXITCODE -ne 0) { throw 'Draft installer attestation failed.' }

$env:SWIFT_SMOKE_ARTIFACTS = $root.FullName
$env:SWIFT_SMOKE_FILE = $name
$env:SWIFT_SMOKE_VERSION = $version
@'
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const { SWIFT_SMOKE_ARTIFACTS: dir, SWIFT_SMOKE_FILE: file, SWIFT_SMOKE_VERSION: version,
  SWIFT_SMOKE_ARCH: arch, SWIFT_SMOKE_APP: app } = process.env;
const read = name => readFileSync(join(dir, name));
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const publicKey = Buffer.from(process.env.SWIFTTUNNEL_UPDATE_MANIFEST_PUBLIC_KEY_B64 ?? "", "base64");
assert.equal(publicKey.length, 32, "Expected the app's Ed25519 update key");
const key = createPublicKey({
  key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicKey]),
  format: "der",
  type: "spki",
});
const manifestBytes = read("swifttunnel-update-manifest.json");
const signature = Buffer.from(read("swifttunnel-update-manifest.sig").toString().trim(), "base64");
assert.ok(verify(null, manifestBytes, key, signature), "Update manifest signature does not verify");
const manifest = JSON.parse(manifestBytes);
const latest = read("latest.json");
const url = `https://github.com/Swift-tunnel/swifttunnel-app/releases/download/v${version}/`;
assert.equal(manifest.version, version);
assert.equal(manifest.tag, `v${version}`);
assert.equal(manifest.latest_json_url, url + "latest.json");
assert.equal(manifest.latest_json_sha256, sha256(latest));
if (app === "Lite") {
  const entry = manifest.lite[arch];
  assert.equal(entry.file, file);
  assert.equal(entry.url, url + file);
  assert.equal(entry.sha256, sha256(read(file)));
} else {
  const platform = arch === "arm64" ? "windows-aarch64" : "windows-x86_64";
  const entry = JSON.parse(latest).platforms[platform];
  assert.equal(entry.url, url + file);
  assert.ok(entry.signature, "Desktop updater signature is missing");
}
'@ | node --input-type=module
if ($LASTEXITCODE -ne 0) { throw 'Update metadata verification failed.' }

function Invoke-MsiCheck([string]$operation, [string]$logName) {
    $logPath = Join-Path $root.FullName $logName
    $arguments = @($operation, ('"{0}"' -f $msi), '/qn', '/norestart', '/L*V', ('"{0}"' -f $logPath))
    $msiProcess = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -WindowStyle Hidden -PassThru
    if (!$msiProcess.WaitForExit(240000)) { throw "Windows Installer timed out ($operation)." }
    if ($msiProcess.ExitCode -notin @(0, 3010)) {
        Select-String -LiteralPath $logPath -Pattern 'error [0-9]{4}|Return value 3' | Select-Object -Last 10
        throw "Windows Installer returned $($msiProcess.ExitCode) ($operation)."
    }
    Write-Host "$app $arch $operation returned $($msiProcess.ExitCode)."
}

Invoke-MsiCheck '/i' 'install.log'
try {
    $x = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $record = Get-ItemProperty -Path $x | Where-Object { $_.DisplayName -ceq $product -and $_.DisplayVersion -ceq $version }
    if (@($record).Count -ne 1) { throw 'Installed product registration did not match the release.' }

    $exeNames = if ($app -eq 'Desktop') { @('swifttunnel-desktop.exe', 'SwiftTunnel.exe') } else { @('swifttunnel-lite.exe') }
    $exe = @(Get-ChildItem -LiteralPath $installed -File | Where-Object { $_.Name -in $exeNames })
    if ($exe.Count -ne 1) { throw 'Installed executable was missing or ambiguous.' }
    $bytes = [IO.File]::ReadAllBytes($exe[0].FullName)
    $machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 0x3c) + 4)
    $expectedMachine = if ($arch -eq 'arm64') { 0xaa64 } else { 0x8664 }
    if ($machine -ne $expectedMachine) { throw 'Installed executable uses the wrong Windows architecture.' }
    if (![Text.Encoding]::Latin1.GetString($bytes).Contains('connect-backup.realorbice.workers.dev')) {
        throw 'The installed executable does not contain the backup hostname.'
    }
    Write-Host "$app $version has the backup enabled in the installed $arch executable."
} finally {
    Invoke-MsiCheck '/x' 'remove.log'
}
if (Test-Path -LiteralPath $exe[0].FullName) { throw 'The uninstall left the app executable in place.' }
