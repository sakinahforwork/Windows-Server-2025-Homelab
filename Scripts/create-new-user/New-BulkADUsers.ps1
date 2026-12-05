#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Bulk-create Active Directory users from a CSV file.

.EXAMPLE
    # Dry run first (no changes made):
    .\New-BulkADUsers.ps1 -CsvPath .\users.csv -WhatIf

    # Real run:
    .\New-BulkADUsers.ps1 -CsvPath .\users.csv
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path $_ })]
    [string]$CsvPath,

    # UPN suffix, e.g. contoso.com
    [string]$UpnSuffix = (Get-ADDomain).DNSRoot,

    # Log of results (includes generated passwords, so protect this file!)
    [string]$OutputLog = ".\New-ADUsers-Result-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
)

function New-RandomPassword {
    param([int]$Length = 14)
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'.ToCharArray()
    $lower = 'abcdefghijkmnpqrstuvwxyz'.ToCharArray()
    $digit = '23456789'.ToCharArray()
    $sym   = '!@#$%^&*-_=+'.ToCharArray()
    $all   = $upper + $lower + $digit + $sym
    $rng   = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    function Pick($set) {
        $b = New-Object byte[] 4; $rng.GetBytes($b)
        $set[[BitConverter]::ToUInt32($b, 0) % $set.Length]
    }
    # Guarantee one of each class, fill the rest randomly, then shuffle
    $chars = @((Pick $upper), (Pick $lower), (Pick $digit), (Pick $sym))
    1..($Length - 4) | ForEach-Object { $chars += (Pick $all) }
    -join ($chars | Sort-Object { Get-Random })
}

$users   = Import-Csv -Path $CsvPath
$results = @()

foreach ($u in $users) {
    $sam = $u.SamAccountName.Trim()
    $row = [ordered]@{ SamAccountName = $sam; Status = ''; Password = ''; Message = '' }

    try {
        # Skip if the account already exists
        if (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue) {
            $row.Status = 'Skipped'; $row.Message = 'Already exists'
            Write-Warning "$sam already exists - skipped."
            $results += [pscustomobject]$row
            continue
        }

        # Use the CSV password if supplied, otherwise generate one
        $plain  = if ($u.Password) { $u.Password } else { New-RandomPassword }
        $secure = ConvertTo-SecureString $plain -AsPlainText -Force

        $params = @{
            Name                  = "$($u.FirstName) $($u.LastName)"
            GivenName             = $u.FirstName
            Surname               = $u.LastName
            DisplayName           = "$($u.FirstName) $($u.LastName)"
            SamAccountName        = $sam
            UserPrincipalName     = "$sam@$UpnSuffix"
            EmailAddress          = $u.Email
            Title                 = $u.Title
            Department            = $u.Department
            Path                  = $u.OU          # e.g. OU=Sales,OU=Users,DC=contoso,DC=com
            AccountPassword       = $secure
            Enabled               = $true
            ChangePasswordAtLogon = $true
        }
        # Remove empty values so New-ADUser doesn't complain
        ($params.Keys | Where-Object { [string]::IsNullOrWhiteSpace($params[$_]) }) |
            ForEach-Object { $params.Remove($_) }

        if ($PSCmdlet.ShouldProcess($sam, 'Create AD user')) {
            New-ADUser @params -ErrorAction Stop

            # Optional: add to groups (semicolon-separated in CSV)
            if ($u.Groups) {
                $u.Groups -split ';' | ForEach-Object {
                    $g = $_.Trim()
                    if ($g) { Add-ADGroupMember -Identity $g -Members $sam -ErrorAction Stop }
                }
            }
            $row.Status = 'Created'; $row.Password = $plain
            Write-Host "Created $sam" -ForegroundColor Green
        }
        else { $row.Status = 'WhatIf' }
    }
    catch {
        $row.Status = 'Failed'; $row.Message = $_.Exception.Message
        Write-Error "$sam : $($_.Exception.Message)"
    }
    $results += [pscustomobject]$row
}

$results | Export-Csv -Path $OutputLog -NoTypeInformation
Write-Host "`nDone. Results written to $OutputLog (contains passwords - store securely, then delete)."
