[CmdletBinding()]
param(
    [switch]$PreBrand,
    [string]$ReleaseTag
)
$ErrorActionPreference = 'Stop'
$env:KEELMATRIX_NO_TELEMETRY = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'

function Invoke-Checked([string]$File, [string[]]$Arguments) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & $File @Arguments
    $exit = $LASTEXITCODE
    Write-Host ('{0} {1} finished in {2:F2}s (exit {3})' -f $File, ($Arguments -join ' '), $timer.Elapsed.TotalSeconds, $exit)
    if ($exit -ne 0) { throw "$File exited with code $exit" }
}

Push-Location (Join-Path $PSScriptRoot '..')
try {
    if ($PreBrand -and ($ReleaseTag -or (Test-Path -LiteralPath 'icon.png'))) {
        throw 'Pre-brand validation applies only before the repository icon exists.'
    }

    $python = if ($IsWindows) { 'python' } else { 'python3' }
    $solution = 'KeelMatrix.SecurityDescriptors.slnx'
    $project = 'src/KeelMatrix.SecurityDescriptors'
    $tests = 'tests/KeelMatrix.SecurityDescriptors.Tests'
    $hostVersions = @('10.0.16', '11.0.1')
    $contract = @('build/contract.py')
    if ($PreBrand) { $contract += '--pre-brand' }
    if ($ReleaseTag) { $contract += @('--tag', $ReleaseTag) }
    Invoke-Checked $python $contract
    Invoke-Checked $python @('build/test_contract.py')
    Invoke-Checked dotnet @('restore', $solution, '--locked-mode', '--force', '--configfile', 'NuGet.Config')
    Invoke-Checked dotnet @('format', $solution, '--no-restore', '--verify-no-changes')
    Invoke-Checked dotnet @('build', $solution, '-c', 'Release', '--no-restore')

    foreach ($hostVersion in $hostVersions) {
        $major = $hostVersion.Split('.')[0]
        foreach ($asset in 'net8.0', 'netstandard2.0') {
            Invoke-Checked dotnet @('test', $tests, '-c', 'Release', '-f', "net$major.0", '--no-restore',
                "-p:TestAsset=$asset", '--blame-hang-timeout', '2m',
                '--environment', "SECURITY_DESCRIPTORS_EXPECT_ASSET=$asset",
                '--environment', "SECURITY_DESCRIPTORS_EXPECT_RUNTIME=$hostVersion",
                '--logger', 'console;verbosity=normal', '--', 'RunConfiguration.TreatNoTestsAsError=true')
        }
    }

    $mode = if ($PreBrand) { 'pre-brand' } else { 'packages' }
    $output = Join-Path 'artifacts' $mode
    if (Test-Path -LiteralPath $output) { throw "Move the existing package output at $output before validating." }
    $pack = @('pack', $project, '-c', 'Release', '--no-build', '--no-restore', '-o', $output)
    if ($PreBrand) { $pack += '-p:PreBrand=true' }
    Invoke-Checked dotnet $pack
    Invoke-Checked $python ($contract + @('--packages', $output))
    Invoke-Checked $python (@('build/consumer.py', $output) + $hostVersions)
}
finally {
    Pop-Location
}
