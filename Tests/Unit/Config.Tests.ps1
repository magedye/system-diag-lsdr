#requires -Version 5.1
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'Config.psm1') -Force
}

Describe 'Config Module' {
    Context 'Get-LsdrDefaultConfigPath' {
        It 'Returns a path ending in config.default.json' {
            $path = Get-LsdrDefaultConfigPath
            $path | Should -Match 'config\.default\.json$'
        }

        It 'Points to an existing file' {
            $path = Get-LsdrDefaultConfigPath
            Test-Path -LiteralPath $path | Should -BeTrue
        }
    }

    Context 'Read-LsdrJsonFile' {
        It 'Reads a valid JSON file' {
            $tempFile = Join-Path $TestDrive 'test.json'
            '{"key": "value"}' | Set-Content -LiteralPath $tempFile
            $result = Read-LsdrJsonFile -Path $tempFile
            $result.key | Should -Be 'value'
        }

        It 'Throws on missing file' {
            { Read-LsdrJsonFile -Path (Join-Path $TestDrive 'nonexistent.json') } | Should -Throw
        }

        It 'Throws on oversized file' {
            $tempFile = Join-Path $TestDrive 'large.json'
            ('x' * 2000) | Set-Content -LiteralPath $tempFile
            { Read-LsdrJsonFile -Path $tempFile -MaxBytes 100 } | Should -Throw
        }
    }

    Context 'Merge-LsdrConfig' {
        It 'Returns default when override is null' {
            $default = [PSCustomObject]@{ a = 1; b = 2 }
            $result = Merge-LsdrConfig -Default $default -Override $null
            $result.a | Should -Be 1
            $result.b | Should -Be 2
        }

        It 'Overrides scalar values' {
            $default = [PSCustomObject]@{ a = 1; b = 2 }
            $override = [PSCustomObject]@{ b = 99 }
            $result = Merge-LsdrConfig -Default $default -Override $override
            $result.a | Should -Be 1
            $result.b | Should -Be 99
        }

        It 'Deep-merges nested objects' {
            $default = [PSCustomObject]@{ nested = [PSCustomObject]@{ x = 1; y = 2 } }
            $override = [PSCustomObject]@{ nested = [PSCustomObject]@{ y = 99 } }
            $result = Merge-LsdrConfig -Default $default -Override $override
            $result.nested.x | Should -Be 1
            $result.nested.y | Should -Be 99
        }
    }

    Context 'Test-LsdrConfig' {
        It 'Rejects null config' {
            $result = Test-LsdrConfig -Config $null
            $result.IsValid | Should -BeFalse
        }

        It 'Does not throw on a completely empty config object' {
            # Regression test: `.PSObject.Properties.Name -contains $section`
            # throws under Set-StrictMode when the object has zero
            # properties, unlike a config merely missing one section.
            { Test-LsdrConfig -Config ([PSCustomObject]@{}) } | Should -Not -Throw
            $result = Test-LsdrConfig -Config ([PSCustomObject]@{})
            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }

        It 'Validates the default config file' {
            $defaultPath = Get-LsdrDefaultConfigPath
            $config = Read-LsdrJsonFile -Path $defaultPath
            $result = Test-LsdrConfig -Config $config
            $result.IsValid | Should -BeTrue
            $result.Errors.Count | Should -Be 0
        }
    }

    Context 'Get-LsdrConfigHash' {
        It 'Returns a 64-character hex string' {
            $config = [PSCustomObject]@{ test = 'value' }
            $hash = Get-LsdrConfigHash -Config $config
            $hash | Should -Match '^[0-9a-f]{64}$'
        }

        It 'Produces consistent hashes' {
            $config = [PSCustomObject]@{ test = 'value' }
            $hash1 = Get-LsdrConfigHash -Config $config
            $hash2 = Get-LsdrConfigHash -Config $config
            $hash1 | Should -Be $hash2
        }
    }
}
