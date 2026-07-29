#requires -Version 5.1
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'Audit.psm1') -Force
}

Describe 'Audit Module' {
    BeforeEach {
        $script:auditPath = Join-Path $TestDrive "audit-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:auditPath -Force
    }

    Context 'Get-LsdrAuditFilePath' {
        It 'Returns a path with current month format' {
            $path = Get-LsdrAuditFilePath -AuditPath $script:auditPath
            $path | Should -Match 'audit-\d{4}-\d{2}\.jsonl$'
        }
    }

    Context 'Get-LsdrLastAuditEntry' {
        It 'Returns genesis for empty audit' {
            $state = Get-LsdrLastAuditEntry -AuditPath $script:auditPath
            $state.Sequence | Should -Be 0
            $state.EntryHash | Should -Be 'GENESIS'
        }
    }

    Context 'Write-LsdrAuditEntry' {
        It 'Creates a hash-chained entry' {
            $entry = Write-LsdrAuditEntry `
                -AuditPath $script:auditPath `
                -Action 'TestAction' `
                -Target 'TestTarget' `
                -RiskLevel 'None' `
                -Result 'Success' `
                -Mode 'ReadOnly'

            $entry.sequence | Should -Be 1
            $entry.previousHash | Should -Be 'GENESIS'
            $entry.entryHash | Should -Not -BeNullOrEmpty
            $entry.action | Should -Be 'TestAction'
        }

        It 'Chains entries correctly' {
            $entry1 = Write-LsdrAuditEntry -AuditPath $script:auditPath -Action 'First' -Target 'T1' -Result 'OK' -Mode 'ReadOnly'
            $entry2 = Write-LsdrAuditEntry -AuditPath $script:auditPath -Action 'Second' -Target 'T2' -Result 'OK' -Mode 'ReadOnly'

            $entry2.sequence | Should -Be 2
            $entry2.previousHash | Should -Be $entry1.entryHash
        }
    }

    Context 'Test-LsdrAuditChain' {
        It 'Validates an intact chain' {
            Write-LsdrAuditEntry -AuditPath $script:auditPath -Action 'A1' -Target 'T1' -Result 'OK' -Mode 'ReadOnly' | Out-Null
            Write-LsdrAuditEntry -AuditPath $script:auditPath -Action 'A2' -Target 'T2' -Result 'OK' -Mode 'ReadOnly' | Out-Null

            $validation = Test-LsdrAuditChain -AuditPath $script:auditPath
            $validation.IsValid | Should -BeTrue
            $validation.EntriesChecked | Should -Be 2
        }

        It 'Returns valid for empty audit directory' {
            $emptyPath = Join-Path $TestDrive "empty-audit-$([guid]::NewGuid().ToString('N'))"
            $null = New-Item -ItemType Directory -Path $emptyPath -Force
            $validation = Test-LsdrAuditChain -AuditPath $emptyPath
            $validation.IsValid | Should -BeTrue
            $validation.EntriesChecked | Should -Be 0
        }

        It 'Does not report a false hash mismatch for a trailing-zero millisecond timestamp' {
            # Regression test: on PowerShell 7+, ConvertFrom-Json auto-parses ISO-8601
            # strings into [DateTime], which drops trailing zeros in the millisecond
            # component on re-serialization (".980Z" -> ".98Z"). Windows PowerShell 5.1
            # does not do this, so the bug is invisible there - build the entry by hand
            # with a deliberately trailing-zero timestamp instead of relying on the
            # live clock to happen to land on one.
            $entryForHash = [PSCustomObject]@{
                entryId       = [guid]::NewGuid().ToString()
                timestampUtc  = '2026-07-24T16:39:58.980Z'
                sequence      = 1
                previousHash  = 'GENESIS'
                userId        = 'TestUser'
                processId     = 1234
                mode          = 'ReadOnly'
                isElevated    = $false
                action        = 'Test'
                target        = 'T1'
                riskLevel     = 'None'
                previewShown  = $false
                approvalState = ''
                result        = 'OK'
                runId         = ''
                executionId   = ''
                details       = $null
            }
            $hash = Get-LsdrEntryHash -Entry $entryForHash
            $finalEntry = $entryForHash | Select-Object entryId, timestampUtc, sequence, previousHash
            $finalEntry | Add-Member -NotePropertyName entryHash -NotePropertyValue $hash
            foreach ($prop in @('userId', 'processId', 'mode', 'isElevated', 'action', 'target', 'riskLevel', 'previewShown', 'approvalState', 'result', 'runId', 'executionId', 'details')) {
                $finalEntry | Add-Member -NotePropertyName $prop -NotePropertyValue $entryForHash.$prop
            }

            $auditPath = Join-Path $TestDrive "trailing-zero-audit-$([guid]::NewGuid().ToString('N'))"
            $null = New-Item -ItemType Directory -Path $auditPath -Force
            $auditFile = Get-LsdrAuditFilePath -AuditPath $auditPath
            ($finalEntry | ConvertTo-Json -Depth 10 -Compress) | Set-Content -LiteralPath $auditFile -Encoding UTF8

            $validation = Test-LsdrAuditChain -AuditPath $auditPath
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
        }
    }
}
