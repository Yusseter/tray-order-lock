$failed = @()

foreach ($test in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..\tests') -Filter '*_test.py' | Sort-Object Name) {
    python $test.FullName
    if ($LASTEXITCODE -ne 0) {
        $failed += $test.Name
    }
}

if ($failed) {
    throw "Failed tests: $($failed -join ', ')"
}

Write-Host 'All tests passed.' -ForegroundColor Green
