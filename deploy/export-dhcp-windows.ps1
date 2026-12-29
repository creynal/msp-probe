<#
.SYNOPSIS
  Exporte les baux DHCP IPv4 actifs dans le format lu par la sonde.
.DESCRIPTION
  Lecture seule : un compte du groupe "DHCP Users" suffit. Le fichier n'est
  remplace qu'en cas de succes. Son transfert vers la sonde revient au RMM.
  Windows Server 2012 ou plus recent, module DhcpServer.
.EXAMPLE
  .\export-dhcp-windows.ps1 -Path C:\ProgramData\probe\dhcp-windows.csv -ScopeId 192.168.1.0
#>
# ASCII only: Windows PowerShell 5.1 misreads UTF-8 without a byte order mark.
param(
    [Parameter(Mandatory = $true)] [string] $Path,
    [string] $ComputerName = 'localhost',
    [string[]] $ScopeId # absent: every scope of the server
)
$ErrorActionPreference = 'Stop'

function Format-Utc($Date) {
    if ($null -eq $Date) { return '' }
    ([datetime]$Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

# The DhcpServer module does not see the preference above: each call repeats it.
$exportedAt = Format-Utc (Get-Date)
$scopes = @(Get-DhcpServerv4Scope -ComputerName $ComputerName -ErrorAction Stop | ForEach-Object { "$($_.ScopeId)" })
# powershell.exe -File hands over a list as one text.
$ScopeId = @($ScopeId -split ',' | Where-Object { $_ })
foreach ($wanted in $ScopeId) {
    if ($scopes -notcontains $wanted) { throw "Etendue inconnue : $wanted" }
}
if ($ScopeId) { $scopes = $ScopeId }

$rows = @(foreach ($scope in $scopes) {
    Get-DhcpServerv4Lease -ComputerName $ComputerName -ScopeId $scope -ErrorAction Stop | ForEach-Object {
        [pscustomobject][ordered]@{
            IPAddress       = "$($_.IPAddress)"
            ClientId        = "$($_.ClientId)"
            HostName        = "$($_.HostName)"
            AddressState    = "$($_.AddressState)"
            LeaseExpiryTime = Format-Utc $_.LeaseExpiryTime
            ExportedAt      = $exportedAt
        }
    }
})
if ($rows.Count -eq 0) { throw "Aucun bail actif, rien d'exportable." }

$partial = "$Path.tmp"
try {
    $rows | Export-Csv -LiteralPath $partial -NoTypeInformation -Encoding UTF8
    Move-Item -LiteralPath $partial -Destination $Path -Force
} finally {
    if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial }
}
