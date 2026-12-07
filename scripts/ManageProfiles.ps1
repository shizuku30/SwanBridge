#Requires -Version 5.1
[CmdletBinding()]
param([string]$StateRoot, [string]$Family)
$ErrorActionPreference = 'Stop'

function Read-SwanBridgeXml([string]$Text, [int]$Limit = 32768) {
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = $Limit
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
    $doc = [Xml.XmlDocument]::new()
    $doc.XmlResolver = $null
    try { $doc.Load($reader) } finally { $reader.Dispose() }
    return $doc
}

function Get-ProfileXml($Profile) {
    if ($Profile.CustomConfiguration -is [Xml.XmlDocument] -and $Profile.CustomConfiguration.DocumentElement) {
        return $Profile.CustomConfiguration.DocumentElement.OuterXml
    }
    return ''
}

function Read-ProfileChange([Xml.XmlElement]$Node, [string]$LocalState) {
    $name = $Node.GetAttribute('name')
    if (!$name -or $name.Length -gt 128 -or $name -match '[\x00-\x1F\\/:]') { throw 'Invalid profile name.' }
    $configuration = Read-SwanBridgeXml ([string]$Node.SelectSingleNode('Configuration').InnerText)
    $root = $configuration.DocumentElement
    $ike = $root.SelectSingleNode('/SwanBridge/Ikev2')
    if (!$ike -or $root.GetAttribute('engine') -cne 'strongswan' -or $root.GetAttribute('schemaVersion') -notin @('1','2')) {
        throw 'Invalid profile configuration.'
    }
    $server = $ike.GetAttribute('server')
    if ($server.Length -gt 253 -or $server -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\z' -or $server.Contains('..')) { throw 'Invalid server name.' }
    $reference = [Guid]::Empty
    if (![Guid]::TryParse($ike.GetAttribute('credentialRef'), [ref]$reference) -or
        !(Test-Path -LiteralPath (Join-Path $LocalState ('Credentials/' + $reference.ToString('B') + '.bin')) -PathType Leaf)) {
        throw 'Missing protected credential.'
    }
    [pscustomobject]@{Name=$name; Server='ikev2://' + $server; Configuration=$configuration}
}

function Add-ManagedProfile($Change, [string]$Provider) {
    $null = Add-VpnConnection -Name $Change.Name -ServerAddress $Change.Server -PlugInApplicationID $Provider `
        -CustomConfiguration $Change.Configuration -IdleDisconnectSeconds 0 -Confirm:$false -ErrorAction Stop
}

function Invoke-ProfileRequest([Xml.XmlDocument]$Request, [string]$LocalState, [string]$Provider) {
    $result = [Xml.XmlDocument]::new()
    $reply = $result.CreateElement('ProfileResult')
    $null = $result.AppendChild($reply)
    $reply.SetAttribute('version', '1')
    $reply.SetAttribute('code', 'Failed')
    $added = 0; $deferred = 0; $blocked = 0
    $root = $Request.DocumentElement
    if ($root.Name -cne 'ProfileRequest' -or $root.GetAttribute('version') -cne '1') { return $result }

    try {
        $current = @{}
        foreach ($vpn in Get-VpnConnection -ErrorAction Stop) { $current[[string]$vpn.Name] = $vpn }
        $allUserNames = @{}
        foreach ($vpn in Get-VpnConnection -AllUserConnection -ErrorAction Stop) { $allUserNames[[string]$vpn.Name] = $true }
        $action = $root.GetAttribute('action')
        if ($action -ceq 'Refresh') {
            foreach ($group in ($root.SelectNodes('Candidate') | Group-Object { $_.GetAttribute('name') })) {
                $name = $group.Name
                if ($current.ContainsKey($name)) {
                    if ($current[$name].PlugInApplicationID -ne $Provider) { ++$blocked }
                    continue
                }
                if ($allUserNames.ContainsKey($name) -or $group.Count -ne 1) { ++$blocked; continue }
                $candidate = [Xml.XmlElement]$group.Group[0]
                if ($candidate.GetAttribute('state') -ne 'Disconnected') { ++$deferred; continue }
                if ($candidate.GetAttribute('supported') -ne '1') { ++$blocked; continue }
                try {
                    $change = Read-ProfileChange $candidate $LocalState
                    Add-ManagedProfile $change $Provider
                    $registered = Get-VpnConnection -Name $name -ErrorAction Stop
                    if ($registered.PlugInApplicationID -ne $Provider -or (Get-ProfileXml $registered) -cne $change.Configuration.DocumentElement.OuterXml) { throw 'Registration could not be verified.' }
                    $current[$name] = $registered
                    ++$added
                }
                catch { ++$blocked }
            }
        }
        elseif ($action -cin @('Create','Update')) {
            $changeNode = $root.SelectSingleNode('Change')
            try { $change = Read-ProfileChange $changeNode $LocalState }
            catch { $reply.SetAttribute('code', 'Invalid'); return $result }
            $name = $change.Name
            if ($action -ceq 'Create') {
                if ($current.ContainsKey($name) -or $allUserNames.ContainsKey($name)) {
                    $reply.SetAttribute('code', 'Exists'); return $result
                }
                Add-ManagedProfile $change $Provider
            }
            else {
                # Re-read just before the write rather than using the list shown in the editor.
                $prior = $current[$name]
                if (!$prior -or $prior.PlugInApplicationID -ne $Provider) { $reply.SetAttribute('code', 'Changed'); return $result }
                $prior = Get-VpnConnection -Name $name -ErrorAction Stop
                if ($prior.PlugInApplicationID -ne $Provider -or [string]$prior.Guid -ne $changeNode.GetAttribute('id') -or
                    (Get-ProfileXml $prior) -cne [string]$changeNode.SelectSingleNode('Expected').InnerText) {
                    $reply.SetAttribute('code', 'Changed'); return $result
                }
                if ([string]$prior.ConnectionStatus -ne 'Disconnected') { $reply.SetAttribute('code', 'Active'); return $result }
                $null = Set-VpnConnection -Name $name -ServerAddress $change.Server -ThirdPartyVpn -PlugInApplicationID $Provider `
                    -CustomConfiguration $change.Configuration -Confirm:$false -ErrorAction Stop
            }
            $saved = Get-VpnConnection -Name $name -ErrorAction Stop
            if ($saved.PlugInApplicationID -ne $Provider -or [string]$saved.ServerAddress -ine $change.Server -or
                (Get-ProfileXml $saved) -cne $change.Configuration.DocumentElement.OuterXml -or
                ($action -ceq 'Update' -and $saved.Guid -ne $prior.Guid)) { return $result }
            $current[$name] = $saved
        }
        else { return $result }

        foreach ($vpn in ($current.Values | Where-Object { $_.PlugInApplicationID -eq $Provider } | Sort-Object Name)) {
            $profile = $result.CreateElement('Profile')
            $profile.SetAttribute('name', [string]$vpn.Name)
            $profile.SetAttribute('id', [string]$vpn.Guid)
            $profile.SetAttribute('state', [string]$vpn.ConnectionStatus)
            $profile.InnerText = Get-ProfileXml $vpn
            $null = $reply.AppendChild($profile)
        }
        $reply.SetAttribute('added', [string]$added)
        $reply.SetAttribute('blocked', [string]$blocked)
        $reply.SetAttribute('deferred', [string]$deferred)
        $reply.SetAttribute('code', 'Ok')
    }
    catch { }
    return $result
}

function Invoke-ProfileQueue([string]$LocalState, [string]$Provider) {
    $queue = Join-Path $LocalState 'ProfileManagement'
    if (!(Test-Path -LiteralPath $queue -PathType Container)) { return }
    if ((Get-Item -LiteralPath $queue -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    $pattern = '^\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}'
    foreach ($file in Get-ChildItem -LiteralPath $queue -File) {
        if ($file.Name -notmatch ($pattern + '\.(request|writing|working|reply|result)$')) { continue }
        if ($file.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddHours(-1)) {
            Remove-Item -LiteralPath $file.FullName -ErrorAction SilentlyContinue
            continue
        }
        if ($file.Extension -ne '.request' -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddSeconds(-30)) { continue }
        $stem = Join-Path $queue $file.BaseName
        $working = $stem + '.working'
        try { [IO.File]::Move($file.FullName, $working) }
        catch [IO.IOException] { continue }
        try {
            $request = Read-SwanBridgeXml ([IO.File]::ReadAllText($working)) 8388608
            $response = Invoke-ProfileRequest $request $LocalState $Provider
            $response.Save($stem + '.reply')
            [IO.File]::Move(($stem + '.reply'), ($stem + '.result'))
        }
        finally { Remove-Item -LiteralPath $working -ErrorAction SilentlyContinue }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Import-Module -Name (Join-Path $PSHOME 'Modules/VpnClient/VpnClient.psd1') -ErrorAction Stop
    Invoke-ProfileQueue $StateRoot $Family
}
