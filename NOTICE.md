# LSDR distribution notices

The owner-controlled LSDR Toolkit and Windows Inspector source is licensed under MIT. See [LICENSE](LICENSE). Archived third-party references and quarantined inputs retain their own rights and are excluded from release archives. The product uses native Windows and PowerShell facilities and ships no third-party SRUM parser.

- **Standard ZIP:** unsigned PowerShell scripts, SHA-256 and an exact package manifest. It does not require a signing certificate. Windows PowerShell 5.1 controls whether the scripts may run. RemoteSigned permits unsigned local scripts but can reject scripts carrying the Internet Zone marker. Use your organization's approved deployment or signing process if policy blocks execution.
- **Signed ZIP:** the runtime additionally verifies Authenticode when checking the signed package manifest. AllSigned requires a chain and publisher already trusted by Windows. The project's optional package uses a self-issued code-signing certificate, thumbprint 64151D531E7D16326C56788BA665C7B413563AC4. Verify the publisher independently with your administrator.

Check the ZIP SHA-256 against the published checksum before extraction. Applications and launchers leave execution policy, certificate stores and downloaded-file markers under host control. See [Microsoft's Windows PowerShell execution-policy documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).
