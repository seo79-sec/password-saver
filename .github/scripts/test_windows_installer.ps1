$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$installDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs/PasswordSaver'
$installedExe = Join-Path $installDir 'password-saver.exe'
$registered = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PasswordSaver'
$startLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'PasswordSaver.lnk'
$desktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'PasswordSaver.lnk'
foreach ($path in @($installDir, $registered, $startLink, $desktopLink)) {
    if (Test-Path -LiteralPath $path) { throw "Setup test requires a clean profile. Found $path" }
}

$setup = (Get-Item -LiteralPath 'build/bin/password-saver-amd64-installer.exe').FullName
$portableExe = (Get-Item -LiteralPath 'build/bin/password-saver.exe').FullName
$fixture = (Get-Item -LiteralPath 'testdata/vault_data_v1_legacy.enc').FullName
$version = (Get-Content -LiteralPath 'wails.json' -Raw | ConvertFrom-Json).info.productVersion
$temp = [IO.Directory]::CreateTempSubdirectory('passwordsaver-setup-').FullName
$env:LOCALAPPDATA = $temp
$env:APPDATA = $temp

function Invoke-Setup([string] $File, [string] $Arguments, [int] $ExpectedCode = 0) {
    $result = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
    if ($result.ExitCode -ne $ExpectedCode) {
        throw "Unexpected exit code $($result.ExitCode) from $File (expected $ExpectedCode)"
    }
}

function Assert-Installed([string] $ExpectedVersion) {
    $info = Get-ItemProperty -LiteralPath $registered
    if ($info.DisplayName -cne 'PasswordSaver' -or $info.DisplayVersion -cne $ExpectedVersion -or
        $info.InstallLocation -ne $installDir -or $info.UninstallString -ne ('"' + (Join-Path $installDir 'uninstall.exe') + '"')) {
        throw 'Unexpected Installed Apps registration'
    }
    foreach ($path in @($startLink, $desktopLink, $installedExe, (Join-Path $installDir 'uninstall.exe'))) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing $path" }
    }
}

function Invoke-Uninstall([int] $ExpectedCode = 0) {
    # Copy to a disposable folder so _?= can wait on the real uninstaller
    # process while it deletes the installed original.
    $copy = Join-Path $temp 'uninstall.exe'
    Copy-Item -LiteralPath (Join-Path $installDir 'uninstall.exe') -Destination $copy -Force
    Invoke-Setup $copy "/S _?=$installDir" $ExpectedCode
}

# Make an older registration with the same installer layout. This fixture
# exercises replacement in place without depending on an external release.
$oldSetup = Join-Path $temp 'old-setup.exe'
Push-Location 'build/windows/installer'
try {
    makensis '-DINFO_PRODUCTVERSION=2.5.0' "-DSETUP_OUTFILE=$oldSetup" "-DARG_WAILS_AMD64_BINARY=$portableExe" project.nsi
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build older installer fixture' }
} finally {
    Pop-Location
}

Invoke-Setup $oldSetup '/S'
Assert-Installed '2.5.0'
Write-Output 'Clean installation and shortcuts verified.'
Invoke-Setup $setup '/S'
Assert-Installed $version
if ((Get-FileHash -LiteralPath $installedExe).Hash -cne (Get-FileHash -LiteralPath $portableExe).Hash) {
    throw 'Installed EXE differs from the portable build'
}
Write-Output 'In-place upgrade and installed EXE hash verified.'

$process = Start-Process -FilePath $installedExe -PassThru -WindowStyle Hidden
try {
    Start-Sleep -Seconds 4
    if ($process.HasExited) { throw "Installed EXE exited during launch ($($process.ExitCode))" }
    Invoke-Uninstall 1
    Assert-Installed $version
    Write-Output 'Removal refused while PasswordSaver was open.'
    $process.Refresh()
    if ($process.MainWindowHandle) {
        if (!$process.CloseMainWindow() -or !$process.WaitForExit(10000)) { throw 'Application did not close normally' }
    } else {
        # A noninteractive runner can hold the installed EXE open without
        # exposing a visible main window to CloseMainWindow.
        Stop-Process -Id $process.Id -Force
        if (!$process.WaitForExit(10000)) { throw 'The test process did not exit' }
    }
} finally {
    if (!$process.HasExited) { Stop-Process -Id $process.Id -Force }
}

$vaultDir = Join-Path $temp 'PasswordSaver/vaults/default'
New-Item -ItemType Directory -Path $vaultDir -Force | Out-Null
$userFiles = @(
    (Join-Path $vaultDir 'vault_data.enc'),
    (Join-Path $vaultDir 'vault_data.enc.bak'),
    (Join-Path $installDir 'synthetic-export.enc'),
    (Join-Path $temp 'synthetic-relay.sqlite')
)
foreach ($path in $userFiles) { Copy-Item -LiteralPath $fixture -Destination $path }
$before = Get-FileHash -LiteralPath $userFiles -Algorithm SHA256
Invoke-Uninstall
foreach ($path in @($registered, $installedExe, (Join-Path $installDir 'uninstall.exe'), $startLink, $desktopLink)) {
    if (Test-Path -LiteralPath $path) { throw "Removal left $path" }
}
foreach ($file in $before) {
    $after = (Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash
    if ($file.Hash -cne $after) { throw "User file changed at $($file.Path)" }
    Write-Output "Unchanged SHA-256 $after for $([IO.Path]::GetFileName($file.Path))"
}

Invoke-Setup $setup '/S'
Assert-Installed $version
Invoke-Uninstall
Write-Output 'Reinstallation and second removal verified.'
