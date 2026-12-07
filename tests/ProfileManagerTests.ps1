#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts/ManageProfiles.ps1')

function Check([bool]$Condition, [string]$Description) {
    if (!$Condition) { throw ('FAIL ' + $Description) }
    Write-Output ('PASS ' + $Description)
}

$provider = 'SwanBridge.Vpn_test'
$state = Join-Path ([IO.Path]::GetTempPath()) ('SwanBridge-profile-test-' + [Guid]::NewGuid().ToString('N'))
$credentials = Join-Path $state 'Credentials'
$null = New-Item -ItemType Directory -Path $credentials
$reference = '{11111111-2222-3333-4444-555555555555}'
$credential = Join-Path $credentials ($reference + '.bin')
[IO.File]::WriteAllBytes($credential, [byte[]]@(0))
$base = '<SwanBridge schemaVersion="2" engine="strongswan"><Ikev2 server="vpn.example.org" credentialRef="' + $reference + '"/><Network/></SwanBridge>'
$withIpv6 = $base.Replace('<Network/>', '<Network allowNativeIpv6="1"/>')
$script:profiles = @{}
$script:allUsers = @{}
$script:adds = 0
$script:updates = 0

function Get-VpnConnection([string]$Name, [switch]$AllUserConnection) {
    $store = if ($AllUserConnection) { $script:allUsers } else { $script:profiles }
    if ($Name) { return $store[$Name] }
    return $store.Values
}
function Add-VpnConnection([string]$Name, [string]$ServerAddress, [string]$PlugInApplicationID, [xml]$CustomConfiguration,
    [int]$IdleDisconnectSeconds, [switch]$Confirm) {
    if ($script:profiles.ContainsKey($Name)) { throw 'Already exists' }
    ++$script:adds
    $script:profiles[$Name] = [pscustomobject]@{Name=$Name; ServerAddress=$ServerAddress; PlugInApplicationID=$PlugInApplicationID;
        CustomConfiguration=$CustomConfiguration.CloneNode($true); Guid=[Guid]::NewGuid(); ConnectionStatus='Disconnected'}
}
function Set-VpnConnection([string]$Name, [string]$ServerAddress, [switch]$ThirdPartyVpn, [string]$PlugInApplicationID,
    [xml]$CustomConfiguration, [switch]$Confirm) {
    if (!$ThirdPartyVpn -or $script:profiles[$Name].PlugInApplicationID -ne $PlugInApplicationID -or
        $script:profiles[$Name].ConnectionStatus -ne 'Disconnected') { throw 'Unexpected update' }
    ++$script:updates
    $script:profiles[$Name].ServerAddress = $ServerAddress
    $script:profiles[$Name].CustomConfiguration = $CustomConfiguration.CloneNode($true)
}

function Request([string]$Action, [string]$Name, [string]$Configuration = $base, [string]$Expected = '', [string]$State = 'Disconnected') {
    $doc = Read-SwanBridgeXml ('<ProfileRequest version="1" action="' + $Action + '"/>')
    $node = $doc.CreateElement($(if ($Action -eq 'Refresh') { 'Candidate' } else { 'Change' }))
    $node.SetAttribute('name', $Name)
    $node.SetAttribute('state', $State)
    $node.SetAttribute('supported', '1')
    if ($script:profiles.ContainsKey($Name)) { $node.SetAttribute('id', [string]$script:profiles[$Name].Guid) }
    $xml = $doc.CreateElement('Configuration'); $xml.InnerText = $Configuration; $null = $node.AppendChild($xml)
    $expectedNode = $doc.CreateElement('Expected'); $expectedNode.InnerText = $Expected; $null = $node.AppendChild($expectedNode)
    $null = $doc.DocumentElement.AppendChild($node)
    return $doc
}

try {
    $result = Invoke-ProfileRequest (Request Refresh 'Legacy profile') $state $provider
    Check ($result.ProfileResult.code -eq 'Ok' -and $result.ProfileResult.added -eq '1' -and $script:adds -eq 1 -and
        $result.ProfileResult.SelectSingleNode('Profile').GetAttribute('name') -eq 'Legacy profile') 'missing legacy profile is registered and listed after read-back'
    $original = Get-ProfileXml $script:profiles['Legacy profile']
    $id = $script:profiles['Legacy profile'].Guid

    $result = Invoke-ProfileRequest (Request Refresh 'Legacy profile' $withIpv6) $state $provider
    Check ($result.ProfileResult.added -eq '0' -and $script:adds -eq 1 -and $script:updates -eq 0 -and
        (Get-ProfileXml $script:profiles['Legacy profile']) -ceq $original) 'refresh reuses an existing system profile without overwriting it from the private copy'

    $result = Invoke-ProfileRequest (Request Update 'Legacy profile' $withIpv6 $original) $state $provider
    $saved = Get-ProfileXml $script:profiles['Legacy profile']
    Check ($result.ProfileResult.code -eq 'Ok' -and $saved -match 'allowNativeIpv6="1"' -and
        $script:profiles['Legacy profile'].Guid -eq $id -and $script:adds -eq 1 -and $script:updates -eq 1) 'desktop save updates the same registered connection and reads the setting back'

    $result = Invoke-ProfileRequest (Request Update 'Legacy profile' $base $original) $state $provider
    Check ($result.ProfileResult.code -eq 'Changed' -and $script:updates -eq 1) 'stale editor content is rejected before writing'
    $request = Request Update 'Legacy profile' $base $saved
    $request.ProfileRequest.Change.SetAttribute('id', [string][Guid]::NewGuid())
    $result = Invoke-ProfileRequest $request $state $provider
    Check ($result.ProfileResult.code -eq 'Changed' -and $script:updates -eq 1) 'a replacement entry with the same name is not overwritten'
    $script:profiles['Legacy profile'].ConnectionStatus = 'Connected'
    $result = Invoke-ProfileRequest (Request Update 'Legacy profile' $base $saved) $state $provider
    Check ($result.ProfileResult.code -eq 'Active' -and $script:updates -eq 1) 'active connections cannot be updated'

    $result = Invoke-ProfileRequest (Request Refresh 'Active legacy' -State 'Connected') $state $provider
    Check ($result.ProfileResult.deferred -eq '1' -and $script:adds -eq 1) 'active legacy connections are deferred rather than registered'

    $script:profiles['Other VPN'] = [pscustomobject]@{Name='Other VPN'; PlugInApplicationID='Other.Provider'}
    $script:allUsers['Shared VPN'] = [pscustomobject]@{Name='Shared VPN'; PlugInApplicationID=$provider}
    foreach ($other in @('Other VPN', 'Shared VPN')) {
        $result = Invoke-ProfileRequest (Request Refresh $other) $state $provider
        Check ($result.ProfileResult.blocked -eq '1' -and $result.ProfileResult.SelectNodes('Profile').Count -eq 1 -and $script:adds -eq 1) ('registration does not overwrite or list the conflicting ' + $other)
    }
    $result = Invoke-ProfileRequest (Request Create 'other vpn') $state $provider
    Check ($result.ProfileResult.code -eq 'Exists' -and $script:adds -eq 1) 'creation rejects a case-insensitive name conflict'

    $result = Invoke-ProfileRequest (Request Refresh 'Missing key' $base.Replace($reference, [string][Guid]::NewGuid())) $state $provider
    Check ($result.ProfileResult.blocked -eq '1' -and $script:adds -eq 1) 'missing protected credentials prevent registration'

    $result = Invoke-ProfileRequest (Request Create 'New system profile') $state $provider
    Check ($result.ProfileResult.code -eq 'Ok' -and $result.ProfileResult.SelectNodes('Profile').Count -eq 2 -and $script:adds -eq 2) 'new profiles are added directly to the Windows store'
}
finally {
    Remove-Item -LiteralPath $credential, $credentials, $state
}
