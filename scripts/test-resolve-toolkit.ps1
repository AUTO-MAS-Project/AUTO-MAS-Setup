# Offline fixture. Use the real ZIP reader and a local Git origin for fallback.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$fixture = [IO.Directory]::CreateTempSubdirectory('test-setup-').FullName
$env:RUNNER_OS = 'Windows'
$env:RUNNER_ARCH = 'X64'
$env:GIT_ALLOW_PROTOCOL = 'file'
$env:GH_TOKEN = 'fixture'
git init -q $fixture
git -C $fixture -c user.name=Fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false commit -qm initial --allow-empty
$sha = git -C $fixture rev-parse HEAD
$origin = ([uri]$fixture).AbsoluteUri
$repoName = 'AUTO-MAS-Project/AUTO-MAS-Setup'
$env:GIT_CONFIG_COUNT = '1'
$env:GIT_CONFIG_KEY_0 = "url.$origin.insteadOf"
$env:GIT_CONFIG_VALUE_0 = "https://github.com/$repoName.git"

$packer = Join-Path $fixture 'mas-pack.exe'
$stub = Join-Path $fixture 'auto-mas-setup.exe'
Set-Content -LiteralPath $packer -Value 'packer'
Set-Content -LiteralPath $stub -Value 'stub'
$inner = Join-Path $fixture 'AUTO-MAS-Setup-Toolkit-windows-x64.zip'
$outer = Join-Path $fixture 'artifact.zip'
Compress-Archive -LiteralPath $packer,$stub -DestinationPath $inner
Compress-Archive -LiteralPath $inner -DestinationPath $outer
$pin = "sha256:$((Get-FileHash -LiteralPath $outer).Hash.ToLowerInvariant())"

function Invoke-RestMethod($Uri, $Headers, $TimeoutSec) {
    if ($Uri -eq "https://api.github.com/repos/$repoName/actions/artifacts/123") {
        if ($scenario -eq 'missing') { throw 'Not found' }
        return @{
            id = 123
            name = 'AUTO-MAS-Setup-Toolkit-windows-x64'
            digest = $pin
            expired = ($scenario -eq 'expired')
            workflow_run = @{ id = 456; head_sha = $sha }
        }
    }
    if ($Uri -ne "https://api.github.com/repos/$repoName/actions/runs/456") { throw 'Unexpected request' }
    $run = @{
        repository = @{ full_name = $repoName }
        head_repository = @{ full_name = $repoName }
        path = '.github/workflows/windows.yml'
        event = 'push'
        head_branch = 'main'
        head_sha = $sha
        conclusion = 'success'
    }
    switch ($scenario) {
        'pr' { $run.event = 'pull_request' }
        'fork' { $run.head_repository.full_name = 'fork/setup' }
        'workflow' { $run.path = '.github/workflows/other.yml' }
        'branch' { $run.head_branch = 'other' }
        'revision' { $run.head_sha = '0' * 40 }
        'failure' { $run.conclusion = 'failure' }
    }
    return $run
}

function Invoke-WebRequest($Uri, $OutFile, $Headers, $TimeoutSec) {
    if ($Uri -ne "https://api.github.com/repos/$repoName/actions/artifacts/123/zip") { throw 'Unexpected download' }
    Copy-Item -LiteralPath $outer -Destination $OutFile
    if ($scenario -eq 'tamper') { Add-Content -LiteralPath $OutFile -Value 'changed' }
}

foreach ($scenario in 'verified','missing','expired','pr','fork','workflow','branch','revision','failure','tamper','digest') {
    $env:GITHUB_OUTPUT = Join-Path $fixture "$scenario.txt"
    $expected = if ($scenario -eq 'digest') { 'sha256:' + ('0' * 64) } else { $pin }
    & (Join-Path $PSScriptRoot 'resolve-toolkit.ps1') -Revision $sha -ArtifactId '123' -Digest $expected
    $key, $value = (Get-Content -LiteralPath $env:GITHUB_OUTPUT -Raw).Trim() -split '=', 2
    $result = @{ $key = $value }
    if ($scenario -eq 'verified') {
        if (-not $result.toolkit -or $result.source) { throw 'Verified toolkit was not selected' }
        foreach ($name in 'mas-pack.exe','auto-mas-setup.exe') {
            $file = Join-Path $result.toolkit $name
            if ((Get-FileHash -LiteralPath $file).Hash -ne (Get-FileHash -LiteralPath (Join-Path $fixture $name)).Hash) {
                throw "Unexpected $name"
            }
        }
    } elseif ($result.toolkit -or -not $result.source -or (git -C $result.source rev-parse HEAD) -cne $sha) {
        throw "Expected same-revision source fallback for $scenario"
    }
}
Write-Host 'All 11 toolkit resolution checks passed'
