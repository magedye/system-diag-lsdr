#requires -Version 5.1

BeforeAll {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    Import-Module (Join-Path $repoRoot 'Core\Reporting.psm1') -Force

    function Get-TestScanResult {
        [CmdletBinding()]
        param()

        $findings = @(
            [PSCustomObject]@{
                status = 'Finding'; severity = 'Low'; title = 'Low finding'
                ruleId = 'TEST.Low'; moduleId = 'TEST'; confidence = 'Medium'
                summary = 'Low detail'; recommendation = 'Low guidance'
            }
            [PSCustomObject]@{
                status = 'Finding'; severity = 'Critical'; title = 'Critical finding'
                ruleId = 'TEST.Critical'; moduleId = 'TEST'; confidence = 'High'
                summary = 'Critical detail'; recommendation = 'Critical guidance'
            }
            [PSCustomObject]@{
                status = 'Finding'; severity = 'High'; title = 'High finding'
                ruleId = 'TEST.High'; moduleId = 'TEST'; confidence = 'High'
                summary = 'High detail'; recommendation = 'High guidance'
            }
        )
        $recommendations = @(
            [PSCustomObject]@{
                kind = 'Guidance'; priority = 2; findingTitle = 'Second recommendation'
                rationale = 'Second rationale'
            }
            [PSCustomObject]@{
                kind = 'Guidance'; priority = 1; findingTitle = 'First recommendation'
                rationale = 'First rationale'
            }
        )

        return [PSCustomObject]@{
            RunManifest = [PSCustomObject]@{
                runId = 'run-1'; profile = 'Quick'; mode = 'ReadOnly'
                startedAtUtc = '2026-07-29T00:00:00.000Z'
                completedAtUtc = '2026-07-29T00:00:01.000Z'
                status = 'Completed'
                summary = [PSCustomObject]@{
                    totalFindings = 3; highestSeverity = 'Critical'
                    modulesRun = 2; modulesFailed = 0
                }
            }
            Findings = $findings
            RecommendedActions = $recommendations
        }
    }
}

Describe 'Console report display controls' {
    It 'Summary view keeps aggregate run information without detailed bodies' {
        $output = Format-LsdrConsoleReport -ScanResult (Get-TestScanResult) -View Summary

        $output | Should -Match 'Total Findings:\s+3'
        $output | Should -Match 'Detailed findings and recommendations remain stored'
        $output | Should -Not -Match 'Critical finding'
        $output | Should -Not -Match 'First recommendation'
    }

    It 'Limits detailed findings after severity ordering without changing stored totals' {
        $output = Format-LsdrConsoleReport -ScanResult (Get-TestScanResult) -MaxFindings 2

        $output | Should -Match 'Critical finding'
        $output | Should -Match 'High finding'
        $output | Should -Not -Match 'Low finding'
        $output | Should -Match 'Showing 2 of 3 findings'
        $output | Should -Match 'Total Findings:\s+3'
    }

    It 'Limits detailed recommendations independently' {
        $output = Format-LsdrConsoleReport -ScanResult (Get-TestScanResult) -MaxRecommendations 1

        $output | Should -Match 'First recommendation'
        $output | Should -Not -Match 'Second recommendation'
        $output | Should -Match 'Showing 1 of 2 recommendations'
    }
}
