@{
    # PSScriptAnalyzer settings for LSDR Toolkit
    Severity = @('Error', 'Warning')

    IncludeRules = @(
        'PSAvoidUsingInvokeExpression'
        'PSAvoidUsingConvertToSecureStringWithPlainText'
        'PSAvoidUsingPlainTextForPassword'
        'PSAvoidUsingUsernameAndPasswordParams'
        'PSAvoidUsingComputerNameHardcoded'
        'PSAvoidUsingEmptyCatchBlock'
        'PSAvoidUsingPositionalParameters'
        'PSAvoidGlobalVars'
        'PSAvoidUsingCmdletAliases'
        'PSUseApprovedVerbs'
        'PSUseCmdletCorrectly'
        'PSMissingModuleManifestField'
        'PSUseShouldProcessForStateChangingFunctions'
        'PSAvoidUsingWriteHost'
        'PSUseDeclaredVarsMoreThanAssignments'
        'PSAvoidTrailingWhitespace'
        'PSUseConsistentWhitespace'
        'PSUseConsistentIndentation'
    )

    ExcludeRules = @()

    Rules = @{
        # Note: PSScriptAnalyzer has no per-rule ExcludeFiles setting. The UI
        # interaction layer (Core\UI.psm1, lsdr.ps1) is exempted from
        # PSAvoidUsingWriteHost per-function instead, via
        # [Diagnostics.CodeAnalysis.SuppressMessageAttribute(...)].
        PSUseConsistentIndentation = @{
            IndentationSize = 4
            Kind = 'space'
        }
        PSUseConsistentWhitespace = @{
            CheckInnerBrace = $true
            CheckOpenBrace = $true
            CheckOpenParen = $true
            CheckOperator = $true
            CheckSeparator = $true
        }
    }
}
