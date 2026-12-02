#requires -Version 5.1
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'Storage.psm1') -Force
}

Describe 'Storage Module' {
    Context 'Write-LsdrJsonAtomic' {
        It 'Writes JSON atomically' {
            $testObj = [PSCustomObject]@{ name = 'test'; value = 42 }
            $path = Join-Path $TestDrive 'atomic-test.json'
            Write-LsdrJsonAtomic -InputObject $testObj -Path $path
            Test-Path -LiteralPath $path | Should -BeTrue
            $content = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            $content.name | Should -Be 'test'
            $content.value | Should -Be 42
        }

        It 'Creates parent directories' {
            $path = Join-Path $TestDrive 'deep\nested\dir\file.json'
            $testObj = [PSCustomObject]@{ key = 'value' }
            Write-LsdrJsonAtomic -InputObject $testObj -Path $path
            Test-Path -LiteralPath $path | Should -BeTrue
        }

        It 'Overwrites existing files' {
            $path = Join-Path $TestDrive 'overwrite.json'
            Write-LsdrJsonAtomic -InputObject ([PSCustomObject]@{ v = 1 }) -Path $path
            Write-LsdrJsonAtomic -InputObject ([PSCustomObject]@{ v = 2 }) -Path $path
            $content = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            $content.v | Should -Be 2
        }

        It 'Persists an intentionally empty array as valid JSON rather than an empty file' {
            $path = Join-Path $TestDrive 'empty-array.json'
            Write-LsdrJsonAtomic -InputObject @() -Path $path

            (Get-Content -LiteralPath $path -Raw -Encoding UTF8).Trim() | Should -Be '[]'
            @(Read-LsdrJsonFile -Path $path).Count | Should -Be 0
        }
    }

    Context 'Write-LsdrJsonlAppend' {
        It 'Appends JSONL lines' {
            $path = Join-Path $TestDrive 'test.jsonl'
            Write-LsdrJsonlAppend -InputObject ([PSCustomObject]@{ seq = 1 }) -Path $path
            Write-LsdrJsonlAppend -InputObject ([PSCustomObject]@{ seq = 2 }) -Path $path
            $lines = Get-Content -LiteralPath $path
            $lines.Count | Should -Be 2
            ($lines[0] | ConvertFrom-Json).seq | Should -Be 1
            ($lines[1] | ConvertFrom-Json).seq | Should -Be 2
        }
    }

    Context 'Read-LsdrJsonFile' {
        It 'Reads valid JSON' {
            $path = Join-Path $TestDrive 'read-test.json'
            '{"hello": "world"}' | Set-Content -LiteralPath $path
            $result = Read-LsdrJsonFile -Path $path
            $result.hello | Should -Be 'world'
        }

        It 'Throws on missing file' {
            { Read-LsdrJsonFile -Path (Join-Path $TestDrive 'missing.json') } | Should -Throw
        }
    }

    Context 'Read-LsdrJsonlFile' {
        It 'Reads multiple JSONL entries' {
            $path = Join-Path $TestDrive 'multi.jsonl'
            '{"id":1}', '{"id":2}', '{"id":3}' | Set-Content -LiteralPath $path
            $results = Read-LsdrJsonlFile -Path $path
            $results.Count | Should -Be 3
        }

        It 'Returns empty array for missing file' {
            $results = Read-LsdrJsonlFile -Path (Join-Path $TestDrive 'nope.jsonl')
            $results.Count | Should -Be 0
        }
    }

    Context 'TUI favorites persistence' {
        It 'Returns safe commonly used defaults before a favorites file exists' {
            $dataRoot = Join-Path $TestDrive 'favorites-defaults'
            $ids = @(Get-LsdrFavoriteIds -DataRoot $dataRoot)

            $ids | Should -Contain 'preset:CpuApplications'
            $ids | Should -Contain 'preset:MemoryApplications'
            $ids | Should -Contain 'preset:PortConnections'
            $ids | Should -Contain 'profile:Quick'
            $ids | Should -Contain 'scenario:SlowComputer'
            $ids | Should -Contain 'action:RemediationCenter'
        }

        It 'Migrates a non-empty version 1 favorites list with the resource presets once' {
            $dataRoot = Join-Path $TestDrive 'favorites-v1-migration'
            $favoritesPath = Get-LsdrFavoritesPath -DataRoot $dataRoot
            $null = New-Item -ItemType Directory -Path (Split-Path $favoritesPath -Parent) -Force
            '{"schemaVersion":"1.0","favoriteIds":["profile:Quick"]}' |
                Set-Content -LiteralPath $favoritesPath -Encoding UTF8

            $ids = @(Get-LsdrFavoriteIds -DataRoot $dataRoot)
            $ids | Should -Contain 'preset:CpuApplications'
            $ids | Should -Contain 'preset:MemoryApplications'
            $ids | Should -Contain 'preset:PortConnections'
            $ids | Should -Contain 'profile:Quick'

            $saved = Read-LsdrJsonFile -Path $favoritesPath
            $saved.defaultSetVersion | Should -Be 3
        }

        It 'Migrates a version 2 favorites list with the generic port preset only once' {
            $dataRoot = Join-Path $TestDrive 'favorites-v2-migration'
            $favoritesPath = Get-LsdrFavoritesPath -DataRoot $dataRoot
            $null = New-Item -ItemType Directory -Path (Split-Path $favoritesPath -Parent) -Force
            '{"schemaVersion":"1.0","defaultSetVersion":2,"favoriteIds":["preset:CpuApplications","profile:Quick"]}' |
                Set-Content -LiteralPath $favoritesPath -Encoding UTF8

            $ids = @(Get-LsdrFavoriteIds -DataRoot $dataRoot)
            $ids | Should -Contain 'preset:PortConnections'
            @($ids | Where-Object { $_ -eq 'preset:PortConnections' }).Count | Should -Be 1

            $saved = Read-LsdrJsonFile -Path $favoritesPath
            $saved.defaultSetVersion | Should -Be 3
        }

        It 'Atomically saves and reloads unique favorite workflow IDs' {
            $dataRoot = Join-Path $TestDrive 'favorites-save'
            Save-LsdrFavoriteIds -DataRoot $dataRoot -FavoriteIds @(
                'profile:Quick'
                'scenario:NetworkOrDns'
                'profile:Quick'
            )

            $ids = @(Get-LsdrFavoriteIds -DataRoot $dataRoot)
            $ids | Should -Be @('profile:Quick', 'scenario:NetworkOrDns')
            Get-LsdrFavoritesPath -DataRoot $dataRoot | Should -Exist
        }

        It 'Preserves an intentionally empty favorites list' {
            $dataRoot = Join-Path $TestDrive 'favorites-empty'
            Save-LsdrFavoriteIds -DataRoot $dataRoot -FavoriteIds @()

            @(Get-LsdrFavoriteIds -DataRoot $dataRoot).Count | Should -Be 0
        }

        It 'Rejects arbitrary command-like favorite identifiers' {
            $dataRoot = Join-Path $TestDrive 'favorites-invalid'
            {
                Save-LsdrFavoriteIds -DataRoot $dataRoot -FavoriteIds @('command:Invoke-Expression value')
            } | Should -Throw
        }
    }

    Context 'Get-LsdrRunHistory PS5.1 array-unrolling regression' {
        It 'Returns an empty array (not $null) when no Runs directory exists' {
            $dataRoot = Join-Path $TestDrive 'history-empty'
            $runs = Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 50

            $null -eq $runs | Should -BeFalse
            $runs -is [System.Array] | Should -BeTrue
            $runs.Count | Should -Be 0
        }

        It 'Returns an array with Count 1 for a single run' {
            $dataRoot = Join-Path $TestDrive 'history-one'
            $runDir = Join-Path $dataRoot 'Runs\2026\08\single-run'
            $null = New-Item -ItemType Directory -Path $runDir -Force
            $manifestPath = Join-Path $runDir 'run.json'
            [PSCustomObject]@{
                runId        = '11111111-1111-1111-1111-111111111111'
                startedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                action       = 'Scan'
                profile      = 'Quick'
                status       = 'Completed'
            } | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8

            $runs = Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 50

            $runs -is [System.Array] | Should -BeTrue
            $runs.Count | Should -Be 1
            $runs[0].runId | Should -Be '11111111-1111-1111-1111-111111111111'
        }

        It 'Returns an array with Count 3 for multiple runs, newest first' {
            $dataRoot = Join-Path $TestDrive 'history-many'
            $runsPath = Join-Path $dataRoot 'Runs\2026\08'
            $ids = @('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'cccccccc-cccc-cccc-cccc-cccccccccccc')
            for ($i = 0; $i -lt $ids.Count; $i++) {
                $runDir = Join-Path $runsPath "run-$i"
                $null = New-Item -ItemType Directory -Path $runDir -Force
                $manifestPath = Join-Path $runDir 'run.json'
                [PSCustomObject]@{
                    runId        = $ids[$i]
                    startedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    action       = 'Scan'
                    profile      = 'Quick'
                    status       = 'Completed'
                } | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
                # Make the files have distinct, descending ages (newest first)
                (Get-Item -LiteralPath $manifestPath).LastWriteTimeUtc = [System.DateTime]::UtcNow.AddMinutes(-$i)
            }

            $runs = Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 50

            $runs -is [System.Array] | Should -BeTrue
            $runs.Count | Should -Be 3
            $runs[0].runId | Should -Be 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        }
    }
}
