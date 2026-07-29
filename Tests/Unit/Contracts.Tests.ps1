#requires -Version 5.1
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'Contracts.psm1') -Force
}

Describe 'Contracts Module' {
    Context 'Get-LsdrContractVersion' {
        It 'Returns version 1.0' {
            Get-LsdrContractVersion | Should -Be '1.0'
        }
    }

    Context 'Get-LsdrProductVersion' {
        It 'Returns version 0.1.0' {
            Get-LsdrProductVersion | Should -Be '0.1.0'
        }
    }

    Context 'Get-LsdrEnumValues' {
        It 'Returns valid ExecutionStatus values' {
            $values = Get-LsdrEnumValues -EnumName 'ExecutionStatus'
            $values | Should -Contain 'Completed'
            $values | Should -Contain 'Failed'
            $values | Should -Contain 'TimedOut'
            $values.Count | Should -Be 5
        }

        It 'Returns valid Severity values' {
            $values = Get-LsdrEnumValues -EnumName 'Severity'
            $values | Should -Contain 'Critical'
            $values | Should -Contain 'Informational'
            $values.Count | Should -Be 5
        }

        It 'Returns valid Mode values' {
            $values = Get-LsdrEnumValues -EnumName 'Mode'
            $values | Should -Contain 'ReadOnly'
            $values | Should -Contain 'Operator'
            $values | Should -Contain 'Developer'
        }
    }

    Context 'Test-LsdrEnumValue' {
        It 'Accepts valid values' {
            Test-LsdrEnumValue -EnumName 'ExecutionStatus' -Value 'Completed' | Should -BeTrue
            Test-LsdrEnumValue -EnumName 'Severity' -Value 'High' | Should -BeTrue
        }

        It 'Rejects invalid values' {
            Test-LsdrEnumValue -EnumName 'ExecutionStatus' -Value 'Invalid' | Should -BeFalse
            Test-LsdrEnumValue -EnumName 'Severity' -Value '' | Should -BeFalse
        }
    }

    Context 'Test-LsdrExecutionResult' {
        It 'Rejects null result' {
            $result = Test-LsdrExecutionResult -Result $null
            $result.IsValid | Should -BeFalse
            $result.Errors | Should -Contain 'Result is null'
        }

        It 'Validates a correct result' {
            $validResult = [PSCustomObject]@{
                contractVersion = '1.0'
                executionId     = [guid]::NewGuid().ToString()
                runId           = [guid]::NewGuid().ToString()
                moduleId        = 'LSDR.DIAG.Snapshot'
                moduleVersion   = '1.0.0'
                startedAtUtc    = '2026-07-24T00:00:00.000Z'
                completedAtUtc  = '2026-07-24T00:00:05.000Z'
                durationMs      = 5000
                executionStatus = 'Completed'
                dataQuality     = 'Complete'
                metrics         = @()
                findings        = @()
                warnings        = @()
                errors          = @()
            }
            $result = Test-LsdrExecutionResult -Result $validResult
            $result.IsValid | Should -BeTrue
            $result.Errors.Count | Should -Be 0
        }

        It 'Detects missing fields' {
            $incomplete = [PSCustomObject]@{
                contractVersion = '1.0'
                executionId     = 'test'
            }
            $result = Test-LsdrExecutionResult -Result $incomplete
            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }

        It 'Does not throw on a completely empty object (a misbehaving module writing literal {})' {
            # Regression test: `.PSObject.Properties.Name -contains $field`
            # throws under Set-StrictMode when the object has zero properties
            # (unlike the "missing one specific field" case above, which is
            # safe) - the exact malformed input this validator exists to
            # reject gracefully rather than crash on.
            { Test-LsdrExecutionResult -Result ([PSCustomObject]@{}) } | Should -Not -Throw
            $result = Test-LsdrExecutionResult -Result ([PSCustomObject]@{})
            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }
    }

    Context 'New-LsdrFinding' {
        It 'Creates a valid finding with GUID' {
            $finding = New-LsdrFinding `
                -RuleId 'TEST.Rule1' `
                -ModuleId 'LSDR.DIAG.Snapshot' `
                -Category 'System' `
                -TargetKey 'Host' `
                -Status 'Finding' `
                -Severity 'Medium' `
                -Confidence 'Low' `
                -DataQuality 'Complete' `
                -Title 'Test finding' `
                -Summary 'This is a test finding summary.' `
                -Recommendation 'No action needed.'

            $finding.findingId | Should -Not -BeNullOrEmpty
            $finding.ruleId | Should -Be 'TEST.Rule1'
            $finding.category | Should -Be 'System'
            $finding.confidence | Should -Be 'Low'
        }
    }

    Context 'New-LsdrMetric' {
        It 'Creates a valid metric' {
            $metric = New-LsdrMetric `
                -MetricId 'cpu.total.percent' `
                -Name 'Total CPU Usage' `
                -Value 45.2 `
                -Unit 'Percent' `
                -Aggregation 'Average'

            $metric.metricId | Should -Be 'cpu.total.percent'
            $metric.value | Should -Be 45.2
            $metric.aggregation | Should -Be 'Average'
        }
    }

    Context 'Get-LsdrUtcTimestamp' {
        It 'Returns ISO 8601 UTC format' {
            $ts = Get-LsdrUtcTimestamp
            $ts | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$'
        }
    }

    Context 'New-LsdrRemediationResult and Test-LsdrRemediationResult' {
        It 'Builds a result that passes its own contract validator' {
            $result = New-LsdrRemediationResult -ExecutionId ([guid]::NewGuid().ToString()) -RunId ([guid]::NewGuid().ToString()) `
                -RemediationId 'LSDR.REM.ClearDnsCache' -RemediationVersion '1.0.0' `
                -StartedAtUtc (Get-LsdrUtcTimestamp) -CompletedAtUtc (Get-LsdrUtcTimestamp) `
                -ExecutionStatus 'Completed' -RiskLevel 'Low' -SimulationMode 'Native' `
                -PreviewShown $true -ApprovalMethod 'Interactive' `
                -RestartRequired 'No' -RollbackAvailability 'None'

            $validation = Test-LsdrRemediationResult -Result $result
            $validation.IsValid | Should -BeTrue
            $validation.Errors.Count | Should -Be 0
        }

        It 'Rejects a result with an invalid executionStatus' {
            $badResult = [PSCustomObject]@{
                contractVersion = '1.0'; executionId = 'x'; runId = 'y'
                remediationId = 'LSDR.REM.ClearDnsCache'; remediationVersion = '1.0.0'
                startedAtUtc = '2026-07-24T00:00:00.000Z'; completedAtUtc = '2026-07-24T00:00:01.000Z'
                executionStatus = 'Blocked'; riskLevel = 'Low'; simulationMode = 'Native'
                previewShown = $true; approvalMethod = 'Interactive'
                preconditions = @(); changes = @(); verification = [PSCustomObject]@{}
                warnings = @(); errors = @(); restartRequired = 'No'; rollbackAvailability = 'None'
            }
            $validation = Test-LsdrRemediationResult -Result $badResult
            $validation.IsValid | Should -BeFalse
        }

        It 'Rejects a result missing required fields' {
            $validation = Test-LsdrRemediationResult -Result ([PSCustomObject]@{ contractVersion = '1.0' })
            $validation.IsValid | Should -BeFalse
            $validation.Errors.Count | Should -BeGreaterThan 0
        }

        It 'Does not throw on a completely empty object' {
            { Test-LsdrRemediationResult -Result ([PSCustomObject]@{}) } | Should -Not -Throw
            (Test-LsdrRemediationResult -Result ([PSCustomObject]@{})).IsValid | Should -BeFalse
        }
    }

    Context 'Test-LsdrFinding' {
        It 'Does not throw on a completely empty object' {
            { Test-LsdrFinding -Finding ([PSCustomObject]@{}) } | Should -Not -Throw
            (Test-LsdrFinding -Finding ([PSCustomObject]@{})).IsValid | Should -BeFalse
        }
    }

    Context 'ConvertTo-LsdrRestartRequiredValue' {
        It 'Maps Never/Possible/Required to No/Possible/Yes' {
            ConvertTo-LsdrRestartRequiredValue -RequiresRestart 'Never' | Should -Be 'No'
            ConvertTo-LsdrRestartRequiredValue -RequiresRestart 'Possible' | Should -Be 'Possible'
            ConvertTo-LsdrRestartRequiredValue -RequiresRestart 'Required' | Should -Be 'Yes'
        }
    }
}
