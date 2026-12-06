param([string]$GradleCommand = '', [string]$NdkVersion = '27.2.12479018')
$ErrorActionPreference = 'Stop'
if (-not $env:JAVA_HOME -or -not $env:ANDROID_HOME) { throw 'Set JAVA_HOME (JDK 21) and ANDROID_HOME (SDK 35) first.' }
if (-not $env:ANDROID_NDK_HOME) { $env:ANDROID_NDK_HOME = Join-Path $env:ANDROID_HOME "ndk\$NdkVersion" }
$env:PATH = "$env:JAVA_HOME\bin;" + $env:PATH
Push-Location $PSScriptRoot
try {
 New-Item -ItemType Directory -Force android/build-tools | Out-Null
 & go build -o android/build-tools/gobind.exe golang.org/x/mobile/cmd/gobind
 if ($LASTEXITCODE -ne 0) { throw 'gobind build failed' }
 $env:PATH = "$PSScriptRoot\android\build-tools;" + $env:PATH
 & go tool gomobile bind '-target=android/arm64' '-androidapi=26' '-javapkg=io.passwordsaver' '-ldflags=-extldflags=-Wl,-z,max-page-size=16384' -o android/app/libs/mobile.aar ./mobileapi
 if ($LASTEXITCODE -ne 0) { throw 'gomobile bind failed' }
 $sdkPath = $env:ANDROID_HOME.Replace('\','/')
 Set-Content android/local.properties "sdk.dir=$sdkPath"
 if ($GradleCommand) { & $GradleCommand -p android --no-daemon assembleDebug }
 else { Push-Location android; try { & .\gradlew.bat --no-daemon assembleDebug } finally { Pop-Location } }
 if ($LASTEXITCODE -ne 0) { throw 'Android build failed' }
 Get-FileHash android/app/build/outputs/apk/debug/app-debug.apk -Algorithm SHA256
} finally { Pop-Location }
