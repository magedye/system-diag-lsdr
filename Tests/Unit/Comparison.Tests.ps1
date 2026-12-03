#requires -Version 5.1
Describe 'Compare-LsdrRun persisted arrays' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '../../Core/Comparison.psm1') -Force
        $beforePath = Join-Path $TestDrive 'before'
        $afterPath = Join-Path $TestDrive 'after'
        $null = New-Item -ItemType Directory -Path $beforePath, $afterPath
    }

    It 'handles runs whose findings and metrics are empty arrays' {
        foreach ($directory in @($beforePath, $afterPath)) {
            foreach ($name in @('findings.json', 'metrics.json')) {
                Set-Content -LiteralPath (Join-Path $directory $name) -Value '[]'
            }
        }
        $result = Compare-LsdrRun -BaselineRunPath $beforePath -CurrentRunPath $afterPath
        $result.summary.newCount | Should -Be 0
        $result.summary.resolvedCount | Should -Be 0
        $result.summary.metricsCompared | Should -Be 0
    }

    It 'compares individual findings and metrics in multi-row arrays' {
        Set-Content -LiteralPath (Join-Path $beforePath 'findings.json') -Value '[{"status":"Finding","ruleId":"Existing"},{"status":"Finding","ruleId":"Gone"}]'
        Set-Content -LiteralPath (Join-Path $afterPath 'findings.json') -Value '[{"status":"Finding","ruleId":"Existing"},{"status":"Finding","ruleId":"New"}]'
        Set-Content -LiteralPath (Join-Path $beforePath 'metrics.json') -Value '[{"metricId":"A","targetKey":"Host","name":"A","unit":"Count","value":2}]'
        Set-Content -LiteralPath (Join-Path $afterPath 'metrics.json') -Value '[{"metricId":"A","targetKey":"Host","name":"A","unit":"Count","value":5},{"metricId":"B","targetKey":"Host","name":"B","unit":"Count","value":1}]'
        $result = Compare-LsdrRun -BaselineRunPath $beforePath -CurrentRunPath $afterPath
        $result.newFindings.ruleId | Should -Be 'New'
        $result.resolvedFindings.ruleId | Should -Be 'Gone'
        $result.persistentFindings.ruleId | Should -Be 'Existing'
        $result.metricComparisons[0].delta | Should -Be 3
        $result.metricComparisons[1].status | Should -Be 'New'
    }
}
