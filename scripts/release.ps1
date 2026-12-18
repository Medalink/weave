#Requires -Version 7
<#
.SYNOPSIS
Builds, signs and publishes the Weave Windows installer to Medalink/weave.
.DESCRIPTION
  release.ps1 -Lane beta [-AppSha <40-hex>] [-Version x.y.z] [-NotesFile <path>] [-DryRun]
  release.ps1 -Lane release [-From v1.0.0-beta] [-NotesFile <path>] [-DryRun]
  release.ps1 -Lane beta -Automatic -AppSha <40-hex>
Machine settings come from parameters, env vars (WEAVE_RELEASE_ROOT, WEAVE_SIGN_COMMAND,
WEAVE_TARGET_DIR, WEAVE_UPDATER_KEY), or gitignored release.local.json with the keys scratch,
signCommand, targetDir, updaterKey and toolCache. The installer and app are Authenticode-signed through
Azure Artifact Signing and timestamped, and the script refuses to publish anything else.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('beta', 'release')][string]$Lane,
    [string]$From,
    [string]$Version,
    [string]$AppSha,
    [switch]$Automatic,
    [string]$NotesFile,
    [string]$SettingsFile,
    [switch]$DryRun,
    [string]$Root,
    [string]$AppRepo = 'Medalink/weave',
    [string]$SignCommand,
    [string]$TargetDir,
    [string]$ToolCache,
    [switch]$AllowToolCacheOnC,
    [string]$UpdaterKey
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($Automatic -and ($Lane -ne 'beta' -or -not $AppSha -or $Version -or $From -or $DryRun -or $NotesFile)) {
    throw 'Use -Automatic only with -Lane beta -AppSha <40-hex>. Omit -Version, -From, -DryRun and -NotesFile.'
}
$customNotes = $null
if ($NotesFile) {
    if (-not (Test-Path -LiteralPath $NotesFile -PathType Leaf)) { throw "Cannot find notes file '$NotesFile'." }
    $customNotes = Get-Content -Raw -LiteralPath $NotesFile
    if ([string]::IsNullOrWhiteSpace($customNotes)) { throw "Notes file '$NotesFile' is empty." }
}

$AppName = 'weave'
$AppTitle = "Weave"
$FirstVersion = '1.0.0'
$TimestampUrl = 'http://timestamp.acs.microsoft.com'
$DefaultSignCommand = Join-Path $HOME '.whisper-release-keys\rewrite\windows\sign-command.json'
$BetaPattern = '^v(\d+\.\d+\.\d+)-beta$'
$StablePattern = '^v(\d+\.\d+\.\d+)$'
$FeedTag = 'beta-channel'
$Placeholder = '0.0.0-dev'

function Write-Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
    $errPath = (New-TemporaryFile).FullName
    try {
        $out = & $Exe @Arguments 2>$errPath
        if ($LASTEXITCODE -ne 0) {
            $why = (Get-Content -Raw -LiteralPath $errPath)
            throw "$Exe $($Arguments -join ' ') exited $LASTEXITCODE`: $($why ?? '')".Trim()
        }
        return , @($out)
    }
    finally { Remove-Item -LiteralPath $errPath -Force -ErrorAction SilentlyContinue }
}

function Get-Gh([string[]]$Arguments) { Invoke-Tool 'gh' $Arguments }

$localSettings = @{}
$localPath = if ($SettingsFile) { $SettingsFile } else { Join-Path (Split-Path $PSScriptRoot) 'release.local.json' }
if ($SettingsFile -and -not (Test-Path -LiteralPath $localPath -PathType Leaf)) {
    throw "Cannot find $localPath. Create it with scratch and updaterKey (signCommand, targetDir and toolCache are optional)."
}
if (Test-Path -LiteralPath $localPath -PathType Leaf) { $localSettings = Get-Content -Raw -LiteralPath $localPath | ConvertFrom-Json -AsHashtable }

function Resolve-Setting([string]$Value, [string]$EnvName, [string]$Key) {
    if ($Value) { return $Value }
    $fromEnv = if ($EnvName) { [Environment]::GetEnvironmentVariable($EnvName) } else { $null }
    if ($fromEnv) { return $fromEnv }
    if ($localSettings[$Key]) { return [string]$localSettings[$Key] }
    return $null
}

$Root = Resolve-Setting $Root 'WEAVE_RELEASE_ROOT' 'scratch'
if (-not $Root) { throw 'No working folder: pass -Root, set WEAVE_RELEASE_ROOT, or put "scratch" in release.local.json.' }
$SignCommand = Resolve-Setting $SignCommand 'WEAVE_SIGN_COMMAND' 'signCommand'
if (-not $SignCommand -and (Test-Path -LiteralPath $DefaultSignCommand)) { $SignCommand = $DefaultSignCommand }
$TargetDir = Resolve-Setting $TargetDir 'WEAVE_TARGET_DIR' 'targetDir'
if (-not $TargetDir) { $TargetDir = Join-Path $Root 'target-release' }
$UpdaterKey = Resolve-Setting $UpdaterKey 'WEAVE_UPDATER_KEY' 'updaterKey'
$ToolCache = Resolve-Setting $ToolCache $null 'toolCache'

function Get-Releases {
    $json = (Get-Gh @('release', 'list', '-R', $AppRepo, '--limit', '1000', '--json', 'tagName,isDraft,isPrerelease,createdAt')) -join "`n"
    if (-not $json) { return , @() }
    return , @($json | ConvertFrom-Json | Where-Object { $_ })
}

function Get-LatestStable([object[]]$Releases) {
    $stable = @($Releases | Where-Object { -not $_.isDraft -and -not $_.isPrerelease -and $_.tagName -match $StablePattern })
    if ($stable.Count -eq 0) { return $null }
    return ($stable | Sort-Object { [version]$_.tagName.TrimStart('v') } -Descending | Select-Object -First 1)
}

function Get-VersionOrder([string]$Text) {
    if ($Text -notmatch '^(\d+)\.(\d+)\.(\d+)(-beta)?$') { throw "'$Text' is not x.y.z or x.y.z-beta" }
    return '{0:D6}.{1:D6}.{2:D6}.{3}' -f [int]$Matches[1], [int]$Matches[2], [int]$Matches[3], $(if ($Matches[4]) { '0' } else { '1' })
}

function Get-NextVersion([object[]]$Releases) {
    if ($Version) {
        if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "-Version must look like 1.0.0, not '$Version'" }
        return $Version
    }
    $names = @($Releases | ForEach-Object { $_.tagName })
    $names += @(Get-Gh @('api', "repos/$AppRepo/git/matching-refs/tags/v", '--paginate', '--jq', '.[].ref') | ForEach-Object { "$_" -replace '^refs/tags/', '' })
    $top = $null
    foreach ($name in $names) {
        if ($name -notmatch '^v(\d+\.\d+\.\d+)(?:-beta)?$') { continue }
        $v = [version]$Matches[1]
        if (-not $top -or $v -gt $top) { $top = $v }
    }
    if (-not $top) { return $FirstVersion }
    return "$($top.Major).$($top.Minor).$($top.Build + 1)"
}

function Assert-BetaUnused([object[]]$Releases, [string]$Next) {
    $taken = @($Releases | Where-Object { $_.tagName -eq "v$Next-beta" } | ForEach-Object { $_.tagName })
    $taken += @(Get-Gh @('api', "repos/$AppRepo/git/matching-refs/tags/v$Next-beta", '--jq', '.[].ref') | ForEach-Object { "$_" -replace '^refs/tags/', '' } | Where-Object { $_ -eq "v$Next-beta" })
    if ($taken.Count) { throw "A beta of $Next already exists ($($taken[0])). Pass a newer -Version, or leave it out." }
}

function Get-NewestBeta([object[]]$Releases) {
    $latest = Get-LatestStable $Releases
    $floor = if ($latest) { [version]($latest.tagName.TrimStart('v')) } else { [version]'0.0.0' }
    $betas = foreach ($r in $Releases) {
        if ($r.isDraft -or $r.tagName -notmatch $BetaPattern) { continue }
        if ([version]$Matches[1] -le $floor) { continue }
        [pscustomobject]@{ Tag = $r.tagName; Version = [version]$Matches[1] }
    }
    $pick = @($betas | Sort-Object Version -Descending | Select-Object -First 1)
    if ($pick.Count -eq 0) { throw 'There is no published beta newer than the latest release. Cut one with -Lane beta first.' }
    return $pick[0].Tag
}

function Get-ReleaseSha([string]$Tag) {
    try {
        $ref = ((Get-Gh @('api', "repos/$AppRepo/git/ref/tags/$Tag")) -join "`n") | ConvertFrom-Json
        $sha = if ($ref.object.type -eq 'commit') { $ref.object.sha }
        else { (Get-Gh @('api', "repos/$AppRepo/commits/$Tag", '--jq', '.sha')) -join '' }
    }
    catch {
        if ($_.Exception.Message -match 'HTTP 404') { return $null }
        throw
    }
    if ($sha -cmatch '^[0-9a-f]{40}$') { return $sha }
    return $null
}

function Get-InstallerName([string]$Tag) {
    $names = @(Get-Gh @('release', 'view', $Tag, '-R', $AppRepo, '--json', 'assets', '--jq', '.assets[].name') | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '_x64-setup\.exe$' })
    if ($names.Count -ne 1) { throw "$Tag has $($names.Count) Windows installers, not one." }
    return $names[0]
}

function Sync-Repo([string]$Repo, [string]$Name) {
    $dir = Join-Path $Root "repos\$Name"
    if (-not (Test-Path -LiteralPath (Join-Path $dir '.git'))) {
        New-Item -ItemType Directory -Force (Split-Path $dir) | Out-Null
        Invoke-Tool 'git' @('clone', '--quiet', "https://github.com/$Repo.git", $dir) | Out-Null
    }
    Invoke-Tool 'git' @('-C', $dir, 'fetch', '--quiet', '--tags', '--force', 'origin', '+refs/heads/main:refs/remotes/origin/main') | Out-Null
    return $dir
}

function Get-MainHead([string]$Repo) { (Get-Gh @('api', "repos/$Repo/commits/main", '--jq', '.sha'))[0].Trim() }

function Assert-OnMain([string]$Repo, [string]$Sha) {
    try { $status = (Get-Gh @('api', "repos/$Repo/compare/main...$Sha", '--jq', '.status'))[0].Trim() }
    catch { throw "-AppSha $Sha is not a commit of $Repo." }
    if ($status -notin @('behind', 'identical')) { throw "-AppSha $Sha is not an ancestor of $Repo main." }
}

function Export-Tree([string]$RepoDir, [string]$Sha, [string]$Dest) {
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Recurse -Force }
    New-Item -ItemType Directory -Force $Dest | Out-Null
    $zip = [IO.Path]::GetFullPath((Join-Path $Dest '..\tree.zip'))
    Invoke-Tool 'git' @('-C', $RepoDir, 'archive', '--format=zip', '-o', $zip, $Sha) | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath $Dest -Force
    Remove-Item -LiteralPath $zip -Force
}

function Set-Stamp([string]$Path, [string]$Pattern, [string]$Replacement, [string]$What) {
    $text = [IO.File]::ReadAllText($Path)
    $count = [regex]::Matches($text, $Pattern).Count
    if ($count -ne 1) { throw "$(Split-Path $Path -Leaf) must hold $What once, found $count. Reconcile it with ui/release.json (roster app check)." }
    [IO.File]::WriteAllText($Path, [regex]::Replace($text, $Pattern, $Replacement), [Text.UTF8Encoding]::new($false))
}

function Set-SourceVersion([string]$Src, [string]$Stamp, [string]$UpdaterNotes) {
    $releasePath = Join-Path $Src 'ui\release.json'
    $release = Get-Content -Raw -LiteralPath $releasePath | ConvertFrom-Json -AsHashtable
    $current = [string]$release['version']
    if ($current -ne $Placeholder -and (Get-VersionOrder $current) -gt (Get-VersionOrder $Stamp)) {
        throw "ui/release.json at this commit names $current, newer than $Stamp. Pass a -Version above it."
    }
    $was = [regex]::Escape($current)
    $desktop = Join-Path $Src 'desktop'
    Set-Stamp (Join-Path $desktop 'Cargo.toml') "(?m)^version = `"$was`"" "version = `"$Stamp`"" "version = `"$current`""
    Set-Stamp (Join-Path $desktop 'Cargo.lock') "(?m)^(name = `"$AppName`"\r?\nversion = )`"$was`"" "`${1}`"$Stamp`"" "$AppName at $current"
    Set-Stamp (Join-Path $desktop 'tauri.conf.json') "(`"version`"\s*:\s*)`"$was`"" "`${1}`"$Stamp`"" "`"version`": `"$current`""
    Set-Stamp (Join-Path $Src 'ui\index.html') "id=`"version`">$was<" "id=`"version`">$Stamp<" "id=`"version`">$current<"

    $notes = @($UpdaterNotes -split '\r?\n' | ForEach-Object { ($_ -replace '^\s*[-*]\s+', '').Trim() } | Where-Object { $_ })
    if ($notes.Count -eq 0) { $notes = @('Maintenance and build updates.') }
    $stampOrder = Get-VersionOrder $Stamp
    $earlier = @(foreach ($entry in @($release) + @($release['history'])) {
            $v = [string]$entry['version']
            if ($v -eq $Placeholder -or (Get-VersionOrder $v) -ge $stampOrder) { continue }
            [ordered]@{ version = $v; notes = @($entry['notes']) }
        })
    $next = [ordered]@{ app = $AppName; version = $Stamp; notes = $notes; history = $earlier }
    [IO.File]::WriteAllText($releasePath, ($next | ConvertTo-Json -Depth 6) + "`n", [Text.UTF8Encoding]::new($false))
}

function Get-ReleaseChanges([string]$RepoDir, [string]$Base, [string]$Tip) {
    $log = @('-C', $RepoDir, '-c', 'i18n.logOutputEncoding=utf-8', 'log', '--no-merges', '--format=%x1e%s%x1f%b')
    $paths = @('--', 'desktop/', 'ui/', ':(exclude)ui/signal/', ':(exclude)ui/packages/')
    $range = if ($Base) { "$Base..$Tip" } else { $Tip }
    $prevEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        try { $lines = Invoke-Tool 'git' ($log + @('--max-count=60', $range) + $paths) }
        catch { $lines = Invoke-Tool 'git' ($log + @('--max-count=30', $Tip) + $paths) }
    }
    finally { [Console]::OutputEncoding = $prevEncoding }

    $heading = '^(?:Asked|What changes|Unchanged on purpose|Expect|Verification)$|^(?:Reverts|Co-Authored-By|Signed-off-by):'
    $internal = 'e2e/|cargo |fleet slot|release\.ps1|git diff|`(?:desktop|ui)/'
    $commitHash = '\([0-9a-f]{7,40}\)|\b[0-9a-f]{40}\b'
    foreach ($record in ($lines -join "`n") -split [char]0x1e) {
        if (-not $record) { continue }
        $title, $body = $record -split [char]0x1f, 2
        $title = (($title -replace $commitHash, '') -replace '\s+', ' ').Trim()
        if (-not $title) { continue }
        $paragraph = foreach ($line in $body.Trim() -split '\r?\n') {
            $line = $line.Trim()
            if (-not $line -or $line -match $heading) { break }
            $line
        }
        $summary = (($paragraph -join ' ' -replace $commitHash, '') -replace '\s+', ' ').Trim()
        if ($summary.Length -gt 320 -or $summary -match '^([-*>] |#)' -or $summary -match $internal) {
            $summary = ''
        }
        [pscustomobject]@{ Title = $title; Summary = $summary }
    }
}

function Read-SignCommand {
    if (-not $SignCommand) { throw "Signing is not set up: pass -SignCommand, set WEAVE_SIGN_COMMAND, put `"signCommand`" in release.local.json, or create $DefaultSignCommand." }
    if (-not (Test-Path -LiteralPath $SignCommand)) { throw "Signing is not set up: $SignCommand does not exist." }
    $sign = Get-Content -Raw -LiteralPath $SignCommand | ConvertFrom-Json -AsHashtable
    if ($sign -isnot [hashtable] -or $sign['cmd'] -isnot [string] -or $sign['args'] -isnot [object[]] -or @($sign['args'] | Where-Object { $_ -ceq '%1' }).Count -ne 1) {
        throw "$SignCommand must be {`"cmd`": `"<tool>`", `"args`": [..., `"%1`"]} with %1 as one argument"
    }
    if (-not (Test-Path -LiteralPath $sign['cmd'])) { throw "The sign tool $($sign['cmd']) does not exist." }
    $signArgs = [string[]]$sign['args']
    if ($signArgs -notcontains $TimestampUrl) { throw "$SignCommand must timestamp with $TimestampUrl (Azure signing certificates last three days, so an untimestamped signature expires)." }
    for ($i = 0; $i -lt $signArgs.Count - 1; $i++) {
        if (($signArgs[$i] -in @('/dlib', '/dmdf')) -and -not (Test-Path -LiteralPath $signArgs[$i + 1])) { throw "Signing needs $($signArgs[$i + 1]) (named by $SignCommand), which does not exist." }
    }
    return $sign
}

function Get-AzTokenExpiry([string]$Resource) {
    [datetime]::Parse((Invoke-Tool 'az' @('account', 'get-access-token', '--resource', $Resource, '--query', 'expiresOn', '-o', 'tsv'))[0])
}

function Test-SignLogin {
    try {
        $expires = Get-AzTokenExpiry 'https://codesigning.azure.net'
        if ($expires -lt (Get-Date).AddMinutes(30)) { $null = Get-AzTokenExpiry 'https://management.azure.com' }
    }
    catch { throw "Signing cannot get an Azure token: $($_.Exception.Message). Run `az login` as the account that owns the signing profile, then rerun." }
    Write-Host 'signing login valid; az renews the signing token as it signs'
}

function Assert-Signed([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "$Path does not exist, so its signature cannot be checked." }
    $s = Get-AuthenticodeSignature -LiteralPath $Path
    if ($s.Status -ne 'Valid') { throw "$(Split-Path $Path -Leaf) is not signed with a certificate Windows trusts: $($s.Status), $($s.StatusMessage)" }
    if (-not $s.TimeStamperCertificate) { throw "$(Split-Path $Path -Leaf) is signed without a timestamp, so it stops verifying when the certificate expires." }
    return $s.SignerCertificate.Subject
}

function New-SignWrapper($Sign, [string]$Dir) {
    $dirPath = (Resolve-Path -LiteralPath $Dir).ProviderPath
    $realArgs = @(foreach ($arg in $Sign['args']) {
            if ($arg -cne '%1' -and -not [IO.Path]::IsPathRooted($arg) -and (Test-Path -LiteralPath $arg)) { (Resolve-Path -LiteralPath $arg).ProviderPath }
            else { $arg }
        })
    @{ cmd = $Sign['cmd']; args = $realArgs } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dirPath 'sign-real.json') -Encoding utf8NoBOM
    $wrapper = Join-Path $dirPath 'sign-and-verify.ps1'
    $body = @'
$ErrorActionPreference = 'Stop'
$real = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'sign-real.json') | ConvertFrom-Json -AsHashtable
$realArgs = @(foreach ($arg in $real['args']) { if ($arg -ceq '%1') { $Target } else { $arg } })
& $real['cmd'] @realArgs
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$name = Split-Path -Leaf $Target
Write-Host "$name signed by $(Assert-Signed $Target)"
Add-Content -LiteralPath (Join-Path $PSScriptRoot 'signed-files.txt') -Value $name -Encoding utf8NoBOM
exit 0
'@
    $text = "param([Parameter(Mandatory)][string]`$Target)`n" + "function Assert-Signed {${function:Assert-Signed}}`n" + $body
    Set-Content -LiteralPath $wrapper -Value $text -Encoding utf8NoBOM
    return @{ cmd = (Join-Path $PSHOME 'pwsh.exe'); args = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $wrapper, '%1') }
}

function Assert-ToolCacheOffC {
    if ($AllowToolCacheOnC -or -not $ToolCache) { return }
    $dir = Join-Path $env:LOCALAPPDATA 'tauri'
    if (Test-Path -LiteralPath $dir) {
        $item = Get-Item -LiteralPath $dir -Force
        if ($item.LinkType -eq 'Junction' -and "$($item.Target)" -like "$ToolCache*") { return }
    }
    throw "Tauri keeps its NSIS tools in $dir, which is not a junction to $ToolCache, so the build would write to C:. Make it a junction, or pass -AllowToolCacheOnC on a PC where C: is fine."
}

function Get-MinisignKeyId([string]$Base64Text) {
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Base64Text.Trim()))
    $line = @($text -split '\r?\n' | Where-Object { $_ })[1]
    return [BitConverter]::ToString([Convert]::FromBase64String($line)[2..9])
}

function Read-UpdaterPubkey([string]$ConfigPath) {
    $conf = Get-Content -Raw -LiteralPath $ConfigPath | ConvertFrom-Json -AsHashtable
    $plugins = $conf['plugins']
    $updater = if ($plugins -is [hashtable]) { $plugins['updater'] }
    if ($updater -isnot [hashtable] -or $updater['active'] -isnot [bool] -or -not $updater['active']) {
        throw "$ConfigPath must set plugins.updater.active to true, or the installed app never checks for this update."
    }
    $key = $updater['pubkey']
    if (-not $key) { throw "$ConfigPath has no plugins.updater.pubkey, so the app cannot verify an update." }
    return [string]$key
}

function New-UpdaterSignature([string]$File, [string]$Pubkey) {
    if (-not $UpdaterKey) { throw 'The updater key is not set: pass -UpdaterKey, set WEAVE_UPDATER_KEY, or put "updaterKey" in release.local.json.' }
    if (-not (Test-Path -LiteralPath $UpdaterKey)) { throw "The updater key $UpdaterKey does not exist." }
    $null = Invoke-Tool 'cargo-tauri' @('signer', 'sign', '-f', $UpdaterKey, '-p', '', $File)
    $sig = (Get-Content -Raw -LiteralPath "$File.sig").Trim()
    if ((Get-MinisignKeyId $sig) -ne (Get-MinisignKeyId $Pubkey)) {
        throw "$UpdaterKey is not the key of the public key in desktop/tauri.conf.json, so no installed $AppTitle would accept this update."
    }
    return $sig
}

function New-Manifest($Plan, [string]$Notes, [string]$InstallerSig, [string]$BaseUrl) {
    $manifest = [ordered]@{
        version   = $Plan.Version
        notes     = $Notes
        pub_date  = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        platforms = [ordered]@{ 'windows-x86_64' = [ordered]@{ signature = $InstallerSig; url = "$BaseUrl/$($Plan.InstallerName)" } }
    }
    return ($manifest | ConvertTo-Json -Depth 6) + "`n"
}

function Update-BetaFeed($Plan, [string]$ManifestPath) {
    $exists = $true
    try { $null = Get-Gh @('release', 'view', $FeedTag, '-R', $AppRepo) } catch { $exists = $false }
    if (-not $exists) {
        $feedNotes = "The Beta track of $AppTitle reads latest.json from this release. It names the newest beta or release. There is nothing to install from here."
        $null = Get-Gh @('release', 'create', $FeedTag, $ManifestPath, '-R', $AppRepo, '--prerelease', '--latest=false', '--target', $Plan.AppSha, '--title', "$AppTitle beta update feed", '--notes', $feedNotes)
        return 'created'
    }
    $current = ((Get-Gh @('release', 'download', $FeedTag, '-R', $AppRepo, '-p', 'latest.json', '-O', '-')) -join "`n") | ConvertFrom-Json
    if ((Get-VersionOrder $Plan.Version) -le (Get-VersionOrder $current.version)) { return "kept $($current.version)" }
    $null = Get-Gh @('release', 'upload', $FeedTag, $ManifestPath, '-R', $AppRepo, '--clobber')
    return 'replaced'
}

function Get-VerifiedManifest($Plan) {
    $back = Join-Path $Root "$($Plan.Version)/downloaded"
    New-Item -ItemType Directory -Force $back | Out-Null
    $null = Get-Gh @('release', 'download', $Plan.Tag, '-R', $AppRepo, '-D', $back, '--clobber', '-p', $Plan.InstallerName, '-p', 'SHA256SUMS.txt', '-p', 'latest.json')
    $tagSha = Get-ReleaseSha $Plan.Tag
    if ($tagSha -ne $Plan.AppSha) { throw "Tag $($Plan.Tag) points at $tagSha, not the built commit $($Plan.AppSha)." }
    $installer = Join-Path $back $Plan.InstallerName
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash.ToLower()
    $sums = Get-Content -LiteralPath (Join-Path $back 'SHA256SUMS.txt')
    if ("$hash  $($Plan.InstallerName)" -notin $sums) { throw "SHA256SUMS.txt does not match the downloaded $($Plan.InstallerName)." }
    Write-Host "downloaded installer signed by $(Assert-Signed $installer)"
    $manifest = Join-Path $back 'latest.json'
    $downloaded = Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json
    $windows = $downloaded.platforms.'windows-x86_64'
    if ($downloaded.version -ne $Plan.Version -or -not $windows.signature -or $windows.url -cne "https://github.com/$AppRepo/releases/download/$($Plan.Tag)/$($Plan.InstallerName)") {
        throw "The downloaded latest.json does not name the signed installer for $($Plan.Tag)."
    }
    return $manifest
}

function Assert-Feed([string]$Url, [string]$Version) {
    $last = $null
    foreach ($try in 1..4) {
        try {
            $file = Join-Path ([IO.Path]::GetTempPath()) "$AppName-feed-$PID.json"
            Invoke-WebRequest -Uri $Url -Headers @{ 'User-Agent' = "$AppName-release" } -OutFile $file
            $feed = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json
            Remove-Item -LiteralPath $file -Force
            if ($feed.version -eq $Version) { return }
            $last = "it names $($feed.version)"
        }
        catch { $last = $_.Exception.Message }
        Start-Sleep -Seconds 5
    }
    throw "The feed $Url does not name $Version ($last)."
}

function New-Notes($Plan, [object[]]$Changes, [string]$CustomNotes) {
    $markdown = if ($CustomNotes) { $CustomNotes.Trim() -replace '\r\n', "`n" }
    elseif ($Changes.Count -eq 0) { '- Maintenance and build updates.' }
    else {
        $items = foreach ($change in $Changes) {
            $title = $change.Title
            if ($Changes.Count -le 5 -and $change.Summary) {
                if ($title -notmatch '[.!?]$') { $title += '.' }
                "- **$title** $($change.Summary)"
            }
            else { "- $title" }
        }
        $items -join "`n"
    }

    $github = @(
        if ($Plan.Lane -eq 'beta') {
            "Preview build for $AppTitle $($Plan.Next)."
            ''
        }
        if ($markdown -notmatch '^#{1,6}\s') {
            '## What changed'
            ''
        }
        $markdown
        ''
        '## Install or update'
        ''
        "- **New install.** Download and run ``$($Plan.InstallerName)``. It installs for your Windows account on Windows 10 or 11 and needs no administrator rights."
        if ($Plan.Lane -eq 'beta') { '- **Already installed.** A beta install offers this update inside the app.' }
        else { "- **Already installed.** $AppTitle checks for updates on its own and offers this one inside the app." }
    )

    $boilerplate = '^(Install:|Commit:|App commit:|Beta of |Built from the same commit|Promoted from |Preview build for )'
    $skipInstall = $false
    $plain = foreach ($line in $markdown -split '\r?\n') {
        $line = $line.Trim() -replace '\*\*|`', '' -replace '\[([^\]]+)\]\([^)]+\)', '$1'
        if ($line -match '^#{1,6}\s+') {
            $line = $line -replace '^#{1,6}\s+', ''
            $skipInstall = $false
        }
        if ($line -eq 'Install or update') { $skipInstall = $true }
        if ($skipInstall -or $line -match $boilerplate) { continue }
        $line
    }
    $updaterText = (($plain -join "`n").Trim() -replace '\n{3,}', "`n`n")
    if ([string]::IsNullOrWhiteSpace($updaterText)) {
        if ($CustomNotes) { throw "Release notes in '$NotesFile' leave no updater text after stripping boilerplate." }
        $updaterText = '- Maintenance and build updates.'
    }
    [pscustomobject]@{
        GitHub  = ($github -join "`n") + "`n"
        Updater = $updaterText
    }
}

if ($AppSha -and $Lane -ne 'beta') { throw '-AppSha is for -Lane beta only: the release lane rebuilds the commit its beta names.' }
if ($AppSha -and $AppSha -cnotmatch '^[0-9a-f]{40}$') { throw "-AppSha must be 40 lowercase hex characters, not '$AppSha'." }
$null = Invoke-Tool 'gh' @('auth', 'status')
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'cargo is not on PATH.' }
if (-not (Get-Command cargo-tauri -ErrorAction SilentlyContinue)) { throw 'cargo-tauri is not on PATH. Install it with cargo install tauri-cli --locked.' }
$null = Invoke-Tool 'cargo-tauri' @('--version')
if ($env:TEMP -like 'C:*' -or $env:TMP -like 'C:*') { throw "TEMP is on C: ($env:TEMP). Point TEMP and TMP at another drive first." }

Write-Step 'Reading releases'
$releases = [object[]](Get-Releases)
$plan = [ordered]@{ Lane = $Lane }
$latestStable = Get-LatestStable $releases
$published = $releases | Where-Object { -not $_.isDraft -and ($_.tagName -match $BetaPattern -or $_.tagName -match $StablePattern) } |
    Sort-Object { Get-VersionOrder $_.tagName.TrimStart('v') } -Descending | Select-Object -First 1

if ($Lane -eq 'beta') {
    if ($AppSha) { Assert-OnMain $AppRepo $AppSha }
    if ($Automatic -and $published) {
        $tag = $published.tagName
        $sha = Get-ReleaseSha $tag
        if (-not $sha) { throw "Tag $tag does not resolve to a commit on $AppRepo." }
        $status = (Get-Gh @('api', "repos/$AppRepo/compare/$AppSha...$sha", '--jq', '.status'))[0].Trim()
        if ($status -in @('identical', 'ahead')) {
            $prior = @{ Tag = $tag; AppSha = $sha; Version = $tag.TrimStart('v'); InstallerName = Get-InstallerName $tag }
            $manifest = Get-VerifiedManifest $prior
            Write-Host "$tag already covers $AppSha. Beta feed: $(Update-BetaFeed $prior $manifest)"
            return
        }
        if ($status -ne 'behind') { throw "$tag and $AppSha have diverged. Check main before publishing." }
    }
    $next = Get-NextVersion $releases
    Assert-BetaUnused $releases $next
    $plan.Next = $next
    $plan.Version = "$next-beta"
    $plan.AppSha = if ($AppSha) { $AppSha } else { Get-MainHead $AppRepo }
}
else {
    $from = if ($From) { $From } else { Get-NewestBeta $releases }
    if ($from -notmatch $BetaPattern) { throw "-From must be a beta tag like v1.0.0-beta, not '$from'" }
    $plan.Next = $Matches[1]
    $plan.Version = $Matches[1]
    $sha = Get-ReleaseSha $from
    if (-not $sha) { throw "Tag $from does not resolve to a commit on $AppRepo, so it cannot be promoted." }
    $plan.AppSha = $sha
    if (@($releases | Where-Object { $_.tagName -eq "v$($plan.Version)" }).Count) { throw "Release v$($plan.Version) already exists. Delete it on GitHub first if it must be redone." }
}
$plan.Tag = "v$($plan.Version)"
Write-Host "$Lane $($plan.Version): app $($plan.AppSha.Substring(0, 12))"

Assert-ToolCacheOffC
$sign = Read-SignCommand
Test-SignLogin
$out = Join-Path $Root $plan.Version
New-Item -ItemType Directory -Force $out | Out-Null
$work = Join-Path $Root "work\$($plan.Version)"
New-Item -ItemType Directory -Force $work | Out-Null

try {
    Write-Step 'Fetching sources'
    $repoDir = Sync-Repo $AppRepo $AppName
    $src = Join-Path $work 'app-src'
    Export-Tree $repoDir $plan.AppSha $src
    $tauriConfig = Join-Path $src 'desktop\tauri.conf.json'
    $productName = (Get-Content -Raw -LiteralPath $tauriConfig | ConvertFrom-Json).productName
    if (-not $productName) { throw "$tauriConfig has no productName." }
    $assetPrefix = $productName -replace '[^A-Za-z0-9._-]+', ''
    if (-not $assetPrefix) { $assetPrefix = $AppName }
    $plan.InstallerName = "$($assetPrefix)_$($plan.Version)_x64-setup.exe"

    $pubkey = Read-UpdaterPubkey $tauriConfig
    $probe = Join-Path $work 'key-probe.txt'
    Set-Content -LiteralPath $probe -Value 'probe' -Encoding ascii
    $null = New-UpdaterSignature $probe $pubkey
    Remove-Item -LiteralPath $probe, "$probe.sig" -Force

    $changes = @()
    if (-not $customNotes) {
        $baseTag = if ($Lane -eq 'release') { if ($latestStable) { $latestStable.tagName } }
        elseif ($published) { $published.tagName }
        $baseSha = if ($baseTag) { Get-ReleaseSha $baseTag }
        $changes = @(Get-ReleaseChanges $repoDir $baseSha $plan.AppSha)
    }
    $notesBundle = New-Notes ([pscustomobject]$plan) $changes $customNotes
    Set-SourceVersion $src $plan.Version $notesBundle.Updater

    Write-Step "Building $AppTitle $($plan.Version) (NSIS, Authenticode-signed)"
    $versionConfig = Join-Path $work 'version.json'
    @{ version = $plan.Version } | ConvertTo-Json | Set-Content -LiteralPath $versionConfig -Encoding utf8NoBOM
    $signConfig = Join-Path $work 'sign.json'
    $signedList = Join-Path $work 'signed-files.txt'
    if (Test-Path -LiteralPath $signedList) { Remove-Item -LiteralPath $signedList -Force }
    @{ bundle = @{ createUpdaterArtifacts = $false; windows = @{ signCommand = (New-SignWrapper $sign $work) } } } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $signConfig -Encoding utf8NoBOM
    $bundleDir = Join-Path $TargetDir 'release\bundle\nsis'
    if (Test-Path -LiteralPath $bundleDir) { Remove-Item -LiteralPath $bundleDir -Recurse -Force }
    $log = Join-Path $out 'build.log'
    $previousTarget = $env:CARGO_TARGET_DIR
    $env:CARGO_TARGET_DIR = $TargetDir
    Push-Location (Join-Path $src 'desktop')
    try {
        & cargo tauri build --ci --bundles nsis --config $versionConfig --config $signConfig -- --locked 2>&1 | Tee-Object -FilePath $log | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 0) { throw "cargo tauri build failed ($LASTEXITCODE); see $log. If the log mentions signing, the signature is the reason." }
    }
    finally {
        Pop-Location
        $env:CARGO_TARGET_DIR = $previousTarget
    }
    $found = @(if (Test-Path -LiteralPath $bundleDir) {
            Get-ChildItem -LiteralPath $bundleDir -Filter "*_$($plan.Version)_x64-setup.exe" -File
        })
    if ($found.Count -ne 1) { throw "The build did not produce one installer for $($plan.Version) in $bundleDir." }
    if ($found[0].Name -ne "$($productName)_$($plan.Version)_x64-setup.exe") { throw "The installer is named $($found[0].Name), not $($productName)_$($plan.Version)_x64-setup.exe." }
    $installer = Join-Path $out $plan.InstallerName
    Copy-Item -LiteralPath $found[0].FullName -Destination $installer -Force

    Write-Step 'Verifying the Authenticode signatures'
    $signedNames = @(if (Test-Path -LiteralPath $signedList) { Get-Content -LiteralPath $signedList })
    if ("$AppName.exe" -notin $signedNames) { throw "Tauri never signed $AppName.exe before packing it, so the installer would hold an unsigned app. See $log." }
    Write-Host "$AppName.exe was signed and timestamped before NSIS packed it"
    Write-Host "$($plan.InstallerName) signed by $(Assert-Signed $installer)"

    Write-Step 'Signing for the updater'
    $installerSig = New-UpdaterSignature $installer $pubkey
    Write-Host "signed $($plan.InstallerName) with key $(Get-MinisignKeyId $pubkey)"

    $sums = Join-Path $out 'SHA256SUMS.txt'
    Set-Content -LiteralPath $sums -Value "$((Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash.ToLower())  $($plan.InstallerName)`n" -Encoding utf8NoBOM -NoNewline

    $notes = Join-Path $out 'notes.md'
    Set-Content -LiteralPath $notes -Value $notesBundle.GitHub -Encoding utf8NoBOM -NoNewline

    $manifestPath = Join-Path $out 'latest.json'
    $baseUrl = "https://github.com/$AppRepo/releases/download/$($plan.Tag)"
    Set-Content -LiteralPath $manifestPath -Value (New-Manifest ([pscustomobject]$plan) $notesBundle.Updater $installerSig $baseUrl) -Encoding utf8NoBOM -NoNewline

    if ($DryRun) {
        Write-Step "Dry run done; nothing published. Files are in $out"
        Get-ChildItem -LiteralPath $out | Select-Object Name, Length | Format-Table -AutoSize | Out-Host
        return
    }

    Write-Step "Creating draft $($plan.Tag) on $AppRepo"
    $create = @('release', 'create', $plan.Tag, $installer, $sums, $manifestPath, '-R', $AppRepo, '--draft', '--target', $plan.AppSha, '--title', "$AppTitle $($plan.Version)", '--notes-file', $notes)
    if ($Lane -eq 'beta') { $create += '--prerelease' }
    $null = Get-Gh $create

    $draftQuery = 'query($owner:String!,$name:String!){repository(owner:$owner,name:$name){releases(first:30,orderBy:{field:CREATED_AT,direction:DESC}){nodes{tagName isDraft databaseId releaseAssets(first:20){nodes{name}}}}}}'
    $repoOwner, $repoName = $AppRepo -split '/', 2
    $draft = $null
    foreach ($try in 1..12) {
        $listed = ((Get-Gh @('api', 'graphql', '-f', "owner=$repoOwner", '-f', "name=$repoName", '-f', "query=$draftQuery")) -join "`n") | ConvertFrom-Json
        $draft = $listed.data.repository.releases.nodes | Where-Object { $_.tagName -eq $plan.Tag -and $_.isDraft } | Select-Object -First 1
        if ($draft) { break }
        Start-Sleep -Seconds 10
    }
    if (-not $draft) { throw "The draft $($plan.Tag) is not on $AppRepo 120 seconds after creating it." }
    $names = @($draft.releaseAssets.nodes | ForEach-Object name)
    foreach ($want in @($plan.InstallerName, 'SHA256SUMS.txt', 'latest.json')) {
        if ($want -notin $names) { throw "The draft is missing $want; it stays a draft for inspection." }
    }

    Write-Step "Publishing $($plan.Tag)"
    $latest = if ($Lane -eq 'release') { 'true' } else { 'false' }
    $null = Get-Gh @('api', '-X', 'PATCH', "repos/$AppRepo/releases/$($draft.databaseId)", '-F', 'draft=false', '-f', "make_latest=$latest")

    Write-Step 'Downloading it back'
    try {
        $downloadedManifest = Get-VerifiedManifest $plan
        if ((Get-FileHash -LiteralPath $downloadedManifest).Hash -ne (Get-FileHash -LiteralPath $manifestPath).Hash) { throw 'The published updater manifest differs from the signed build.' }
    }
    catch {
        $null = Get-Gh @('api', '-X', 'PATCH', "repos/$AppRepo/releases/$($draft.databaseId)", '-F', 'draft=true')
        throw "Published $($plan.Tag), but checking it after download failed, so it is a draft again: $($_.Exception.Message)"
    }

    Write-Step "Updating the Beta feed ($FeedTag)"
    Write-Host "beta feed: $(Update-BetaFeed ([pscustomobject]$plan) $manifestPath)"
    if ($Lane -eq 'release') { Assert-Feed "https://github.com/$AppRepo/releases/latest/download/latest.json" $plan.Version }
    $feedNow = ((Get-Gh @('release', 'download', $FeedTag, '-R', $AppRepo, '-p', 'latest.json', '-O', '-')) -join "`n") | ConvertFrom-Json
    Write-Host "beta feed names $($feedNow.version)"

    Write-Step 'Done'
    Write-Host "https://github.com/$AppRepo/releases/tag/$($plan.Tag)"
    if ($Lane -eq 'beta') { Write-Host "Promote: pwsh scripts/release.ps1 -Lane release -From $($plan.Tag)" }
}
finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
