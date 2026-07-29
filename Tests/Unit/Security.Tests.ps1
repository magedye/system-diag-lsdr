#requires -Version 5.1
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'Security.psm1') -Force
}

Describe 'Security Module' {
    Context 'Protect-LsdrSensitiveString' {
        It 'Masks strings preserving leading characters' {
            $result = Protect-LsdrSensitiveString -Value 'AdminUser' -RevealChars 2
            $result | Should -Be 'Ad*******'
        }

        It 'Returns empty string unchanged' {
            $result = Protect-LsdrSensitiveString -Value ''
            $result | Should -Be ''
        }

        It 'Fully masks short strings' {
            $result = Protect-LsdrSensitiveString -Value 'AB' -RevealChars 2
            $result | Should -Be '**'
        }
    }

    Context 'Protect-LsdrIpAddress' {
        It 'Masks last two octets of IPv4' {
            $result = Protect-LsdrIpAddress -IpAddress '192.168.1.100'
            $result | Should -Be '192.168.*.*'
        }

        It 'Handles empty string' {
            $result = Protect-LsdrIpAddress -IpAddress ''
            $result | Should -Be ''
        }
    }

    Context 'Test-LsdrPathSafe' {
        It 'Accepts paths within approved root' {
            $root = $TestDrive
            $safePath = Join-Path $TestDrive 'subdir\file.txt'
            Test-LsdrPathSafe -Path $safePath -ApprovedRoot $root | Should -BeTrue
        }

        It 'Rejects paths outside approved root' {
            $root = Join-Path $TestDrive 'approved'
            $null = New-Item -ItemType Directory -Path $root -Force
            $outsidePath = Join-Path $TestDrive 'outside\file.txt'
            Test-LsdrPathSafe -Path $outsidePath -ApprovedRoot $root | Should -BeFalse
        }
    }

    Context 'Test-LsdrProhibitedCommand' {
        It 'Detects Invoke-Expression' {
            $result = Test-LsdrProhibitedCommand -Content 'Invoke-Expression $cmd'
            $result.IsClean | Should -BeFalse
            $result.Violations.Count | Should -BeGreaterThan 0
        }

        It 'Detects EncodedCommand' {
            $result = Test-LsdrProhibitedCommand -Content 'powershell -EncodedCommand ABC123'
            $result.IsClean | Should -BeFalse
        }

        It 'Passes clean content' {
            $result = Test-LsdrProhibitedCommand -Content 'Get-Process | Select-Object Name'
            $result.IsClean | Should -BeTrue
            $result.Violations.Count | Should -Be 0
        }
    }
}
