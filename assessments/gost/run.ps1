# Run from any directory with Go 1.26.4 and a Windows C compiler on PATH.
# No application or provider binary is installed or published by this script.
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$previousCGO = $env:CGO_ENABLED
try {
    $env:CGO_ENABLED = '1'
    go mod download
    if ($LASTEXITCODE -ne 0) { throw 'go mod download failed' }
    go mod verify
    if ($LASTEXITCODE -ne 0) { throw 'go mod verify failed' }
    go test -race -count=1 -v ./... 2>&1 | Tee-Object results-windows-amd64.txt
    if ($LASTEXITCODE -ne 0) { throw 'assessment tests failed' }
    $packages = @(
        'github.com/krotos139/go-gostcrypto/gost3412/kuznyechik',
        'github.com/krotos139/go-gostcrypto/mgm',
        'github.com/maxyotka/gost-crypto/gost341215',
        'github.com/maxyotka/gost-crypto/mgm',
        'github.com/pedroalbanese/gogost/gost3412128',
        'github.com/pedroalbanese/gogost/mgm',
        'github.com/bi-zone/ruwireguard-go/crypto/gosthopper',
        'github.com/bi-zone/ruwireguard-go/crypto/mgm',
        'github.com/tarantool/go-gostcrypto/kuznyechik',
        'github.com/tarantool/go-gostcrypto/mgm'
    )
    go test -race -count=1 @packages 2>&1 | Tee-Object upstream-windows-amd64.txt
    if ($LASTEXITCODE -ne 0) { throw 'upstream tests failed' }
} finally {
    $env:CGO_ENABLED = $previousCGO
    Pop-Location
}
